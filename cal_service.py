"""Record pipeline results, gate human review, and audit report links before release."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from urllib.parse import parse_qs, urlsplit
from uuid import UUID, uuid4, uuid5

from botocore.exceptions import BotoCoreError, ClientError
import sqlalchemy as sa

from cal_models import audits, runs
from calibration_storage.object_storage import Actor as StorageActor, Artifact, LINK_SECONDS
from calibration_storage.permissions import RUN_CREATE, RUN_READ, VERSION_APPROVE
from calibration_storage.scan_artifacts import scan_bytes


RUN_REVIEW = "calibration.run.review"
PUBLIC_FIELDS = tuple(c.name for c in runs.c if c.name not in {"deleted_at", "report_sha256", "report_suffix"})
INITIAL_FIELDS = ("kind", "dataset_type", "dataset_hash", "code_version", "config")
RESULT_FIELDS = ("status", "metrics_summary", "recommendations")


class RunProblem(Exception):
    def __init__(self, status, code):
        self.status = status
        self.code = code


@dataclass(frozen=True)
class Principal:
    id: UUID
    org_id: UUID
    site_id: UUID
    points: frozenset[str]
    credential_type: str

    @property
    def storage_actor(self):
        return StorageActor(self.id, self.org_id, self.site_id, self.points)


def require(actor, point, credential_type=None):
    if not isinstance(actor, Principal) or (credential_type is not None and actor.credential_type != credential_type):
        raise RunProblem(401, "service_token_required" if credential_type == "service" else "authentication_required")
    if point not in actor.points:
        raise RunProblem(403, "permission_required")


def source_scope(actor):
    return (runs.c.org_id == actor.org_id, runs.c.site_id == actor.site_id, runs.c.deleted_at.is_(None))


def public(row):
    return {name: row[name] for name in PUBLIC_FIELDS}


def utc_now():
    return datetime.now(timezone.utc)


class CalibrationService:
    def __init__(self, engine, storage, names, clock=utc_now):
        self.engine = engine
        self.storage = storage
        self.names = names
        self.clock = clock

    def _privacy_check(self, value):
        try:
            payload = json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
            if len(payload) > 262_144:
                raise RunProblem(422, "run_metadata_too_large")
            if scan_bytes(payload, ".json", self.names):
                raise RunProblem(422, "calibration_data_rejected")
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise RunProblem(422, "calibration_data_invalid") from exc

    def _run(self, db, actor, ident, *, lock=False):
        query = sa.select(runs).where(runs.c.id == ident, *source_scope(actor))
        row = db.execute(query.with_for_update() if lock else query).mappings().one_or_none()
        if row is None:
            raise RunProblem(404, "calibration_run_not_found")
        return row

    def _upload(self, actor, ident, suffix, content):
        digest = sha256(content).hexdigest()
        artifact = Artifact(uuid5(ident, f"{suffix}/{digest}"), actor.org_id, actor.site_id, suffix)
        try:
            self.storage.publish(actor.storage_actor, artifact, content, self.names)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code not in {"412", "PreconditionFailed"}:
                raise RunProblem(503, "report_storage_unavailable") from exc
            try:
                stream = self.storage.client.get_object(Bucket=self.storage.bucket, Key=artifact.key)["Body"]
                with stream:
                    previous = stream.read(len(content) + 1)
                if sha256(previous).hexdigest() != digest:
                    raise RunProblem(503, "report_storage_inconsistent")
            except (ClientError, BotoCoreError) as verify_error:
                raise RunProblem(503, "report_storage_unavailable") from verify_error
        except (ValueError, RecursionError) as exc:
            raise RunProblem(422, "calibration_report_rejected") from exc
        except (RuntimeError, BotoCoreError) as exc:
            raise RunProblem(503, "report_storage_unavailable") from exc
        return {"report_file_id": artifact.id, "report_sha256": digest, "report_suffix": suffix}

    def register(self, actor, ident, data, report):
        require(actor, RUN_CREATE, "service")
        self._privacy_check({k: data[k] for k in ("code_version", "config", "metrics_summary", "recommendations")})
        ident = ident or uuid4()
        now = self.clock()
        artifact_fields = ("report_file_id", "report_sha256", "report_suffix")
        with self.engine.begin() as db:
            db.execute(sa.select(sa.func.pg_advisory_xact_lock(sa.func.hashtextextended(f"cal_run/{ident}", 0))))
            current = db.execute(sa.select(runs).where(runs.c.id == ident).with_for_update()).mappings().one_or_none()
            if current is not None:
                if (current["org_id"], current["site_id"], current["started_by"], current["deleted_at"]) != (
                    actor.org_id, actor.site_id, actor.id, None,
                ):
                    raise RunProblem(404, "calibration_run_not_found")
                if any(current[name] != data[name] for name in INITIAL_FIELDS):
                    raise RunProblem(409, "run_input_changed")
                initial_report = {name: current[name] for name in artifact_fields}
                if current["status"] != "running":
                    matching_report = report is None or (current["report_suffix"] == report[0]
                                                          and current["report_sha256"] == sha256(report[1]).hexdigest())
                    existing_metrics = current["metrics_summary"].copy()
                    if "shadow_runs" not in data["metrics_summary"]:
                        existing_metrics.pop("shadow_runs", None)
                    if (existing_metrics == data["metrics_summary"] and matching_report and all(
                        current[name] == data[name] for name in ("status", "recommendations")
                    )):
                        return public(current), False
                    raise RunProblem(409, "run_already_finalized")
            else:
                initial_report = dict.fromkeys(artifact_fields)
            if data["status"] == "succeeded" and report is None and initial_report["report_file_id"] is None:
                raise RunProblem(422, "report_required_for_success")
            if report is not None and initial_report["report_file_id"] is not None:
                if initial_report["report_sha256"] != sha256(report[1]).hexdigest() or initial_report["report_suffix"] != report[0]:
                    raise RunProblem(409, "run_report_changed")
                report = None
            stored = self._upload(actor, ident, *report) if report is not None else initial_report
            if current is None:
                change = runs.insert().values(id=ident, org_id=actor.org_id, site_id=actor.site_id, started_by=actor.id,
                                              created_by=actor.id, created_at=now, updated_at=now, **data, **stored)
            else:
                result = {key: data[key] for key in RESULT_FIELDS}
                shadow = current["metrics_summary"].get("shadow_runs")
                if shadow is not None:
                    result["metrics_summary"] = result["metrics_summary"] | {"shadow_runs": shadow}
                change = runs.update().where(runs.c.id == ident).values(updated_at=now, **result, **stored)
            row = db.execute(change.returning(runs)).mappings().one()
        return public(row), current is None

    def list(self, actor, *, kind=None, status=None, from_at=None, to_at=None, limit=50, offset=0):
        require(actor, RUN_READ)
        if ((from_at is not None and from_at.utcoffset() is None) or (to_at is not None and to_at.utcoffset() is None)
                or (from_at is not None and to_at is not None and from_at >= to_at)):
            raise RunProblem(422, "invalid_time_range")
        query = sa.select(runs).where(*source_scope(actor))
        conditions = ((kind, runs.c.kind == kind), (status, runs.c.status == status))
        for value, condition in conditions:
            if value is not None:
                query = query.where(condition)
        if from_at is not None:
            query = query.where(runs.c.created_at >= from_at)
        if to_at is not None:
            query = query.where(runs.c.created_at < to_at)
        query = query.order_by(runs.c.created_at.desc(), runs.c.id.desc()).limit(limit + 1).offset(offset)
        with self.engine.connect() as db:
            rows = db.execute(query).mappings().all()
        return {"items": [public(row) for row in rows[:limit]], "next_offset": offset + limit if len(rows) > limit else None}

    def detail(self, actor, ident):
        require(actor, RUN_READ)
        with self.engine.connect() as db:
            return public(self._run(db, actor, ident))

    def _audit(self, db, actor, row, action, details):
        now = self.clock()
        db.execute(audits.insert().values(org_id=actor.org_id, site_id=actor.site_id, created_by=actor.id,
                                          created_at=now, updated_at=now, run_id=row["id"], action=action,
                                          report_file_id=row["report_file_id"], details=details))

    def report(self, actor, ident):
        require(actor, RUN_READ)
        with self.engine.begin() as db:
            row = self._run(db, actor, ident)
            if row["report_file_id"] is None:
                raise RunProblem(404, "calibration_report_not_found")
            artifact = Artifact(row["report_file_id"], row["org_id"], row["site_id"], row["report_suffix"])
            try:
                link = self.storage.download_link(actor.storage_actor, artifact, audit=lambda info: self._audit(
                    db, actor, row, info.action, {"expires_after_seconds": info.expires_after_seconds},
                ))
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") in {"404", "NoSuchKey", "NotFound"}:
                    raise RunProblem(404, "calibration_report_not_found") from exc
                raise RunProblem(503, "report_storage_unavailable") from exc
            except (BotoCoreError, RuntimeError, ValueError) as exc:
                raise RunProblem(503, "report_storage_unavailable") from exc
        timestamp = parse_qs(urlsplit(link).query)["X-Amz-Date"][0]
        issued = datetime.strptime(timestamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        return {"download_url": link, "expires_in": LINK_SECONDS, "expires_at": issued + timedelta(seconds=LINK_SECONDS)}

    def review(self, actor, ident, decision, note):
        require(actor, RUN_READ, "person")
        if actor.points.isdisjoint({RUN_REVIEW, VERSION_APPROVE}):
            raise RunProblem(403, "review_permission_required")
        self._privacy_check(note)
        with self.engine.begin() as db:
            row = self._run(db, actor, ident, lock=True)
            if row["status"] != "succeeded":
                raise RunProblem(409, "calibration_run_not_reviewable")
            now = self.clock()
            result = db.execute(runs.update().where(runs.c.id == ident).values(
                status="reviewed", review_decision=decision, review_note=note, reviewed_by=actor.id,
                reviewed_at=now, updated_at=now,
            ).returning(runs)).mappings().one()
            self._audit(db, actor, result, "calibration.run.reviewed", {"decision": decision})
        return public(result)
