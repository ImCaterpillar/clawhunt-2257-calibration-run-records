from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import socket
from threading import Barrier, Thread
from time import monotonic, sleep
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit, urlunsplit
from uuid import UUID, uuid4

from alembic import command
from alembic.config import Config
from fastapi import FastAPI, Header
import httpx
import pytest
import sqlalchemy as sa
import uvicorn

from cal_api import build_router
from cal_models import audits, runs
from cal_service import CalibrationService, Principal, RUN_CREATE, RUN_READ, RUN_REVIEW
from calibration_storage.object_storage import CalibrationStorage
from calibration_storage.permissions import ROLE_POINTS
from calibration_storage.scan_artifacts import NameHashes
from s3_proof import BUCKET, s3_fixture


ROOT = Path(__file__).resolve().parent
BASE = "/api/admin/calibration/runs"
ORG, SITE, PIPELINE, REVIEWER = map(UUID, [f"00000000-0000-4000-8000-{i:012d}" for i in range(22571, 22575)])
AT = datetime(2026, 11, 30, 1, 0, tzinfo=timezone.utc)
IDENT_HASH = sha256(b"fictional organization metrics snapshots").hexdigest()
REPORT = b"<!doctype html><html lang='en'><title>Fictional calibration</title><p>NDCG 0.70 to 0.77</p></html>"
FIXTURE_NAME = "虚构联系人甲"
FIXTURE_HASH_KEY = b"local test-only identifier digest"


def fixture_body(**changes):
    data = {"id": str(uuid4()), "kind": "both", "dataset_type": "synthetic", "dataset_hash": IDENT_HASH,
            "config": {"dataset_cutoff": "2026-11-29", "seed": 2257}, "code_version": "calibration/1.4.0",
            "status": "succeeded", "metrics_summary": {"matching": {"ndcg_at_10": {"current": 0.70, "candidate": 0.77}}},
            "recommendations": {"health": {"weights": {"event": 30, "interaction": 25, "resource": 20,
                                                       "opportunity": 15, "space": 10},
                                           "thresholds": {"active_min": 60, "silent_max": 40, "silent_days": 60},
                                           "missing_policy": "renormalize"}},
            "report": {"format": "html", "content_base64": b64encode(REPORT).decode()}}
    return data | changes


def headers(label):
    return {"Authorization": f"Bearer fixture-{label}"}


def forbidden_audit(*_):
    raise AssertionError("report must audit in the API database transaction")


@pytest.fixture(scope="module")
def s3():
    with pytest.MonkeyPatch.context() as patch:
        with s3_fixture(patch) as resources:
            client, opener, version = resources
            store = CalibrationStorage(client, BUCKET, forbidden_audit)
            assert store.configure_lifecycle()["rules"][0]["Expiration"] == {"Days": 180}
            yield store, opener, version


@pytest.fixture
def runtime(monkeypatch, s3):
    base = sa.make_url(os.environ["PROOF_DATABASE_URL"])
    admin = sa.create_engine(base, isolation_level="AUTOCOMMIT", hide_parameters=True)
    database = f"proof_{uuid4().hex}"
    with admin.connect() as db:
        db.exec_driver_sql(f"CREATE DATABASE {database}")
    url = base.set(database=database)
    engine = sa.create_engine(url, hide_parameters=True)
    monkeypatch.setenv("CAL_RUN_DATABASE_URL", str(url))
    config = Config(str(ROOT / "alembic.ini"))
    command.upgrade(config, "head")
    at = [AT]
    digest = hmac.digest(FIXTURE_HASH_KEY, FIXTURE_NAME.encode(), sha256).hex()
    names = NameHashes.load(FIXTURE_HASH_KEY, [{"length": len(FIXTURE_NAME), "hmac_sha256": digest}])
    service = CalibrationService(engine, s3[0], names, clock=lambda: at[0])
    principals = {
        "pipeline": Principal(PIPELINE, ORG, SITE, frozenset({RUN_CREATE}), "service"),
        "pipeline2": Principal(uuid4(), ORG, SITE, frozenset({RUN_CREATE}), "service"),
        "human-creator": Principal(uuid4(), ORG, SITE, frozenset(ROLE_POINTS["data_admin"]), "person"),
        "missing-create": Principal(uuid4(), ORG, SITE, frozenset({RUN_READ}), "service"),
        "read": Principal(uuid4(), ORG, SITE, frozenset(ROLE_POINTS["group_management"]), "person"),
        "review": Principal(REVIEWER, ORG, SITE, frozenset({RUN_READ, RUN_REVIEW}), "person"),
        "supervisor": Principal(REVIEWER, ORG, SITE, frozenset(ROLE_POINTS["operations_supervisor"]), "person"),
        "service-review": Principal(uuid4(), ORG, SITE, frozenset({RUN_READ, RUN_REVIEW}), "service"),
        "foreign-org": Principal(uuid4(), uuid4(), SITE, frozenset({RUN_READ, RUN_REVIEW}), "person"),
        "foreign-site": Principal(uuid4(), ORG, uuid4(), frozenset({RUN_READ, RUN_REVIEW}), "person"),
        "admin": Principal(uuid4(), ORG, SITE, frozenset(ROLE_POINTS["system_admin"]), "person"),
    }

    def fixture_auth(authorization: str | None = Header(default=None)):
        if authorization and authorization.startswith("Bearer fixture-"):
            return principals.get(authorization.removeprefix("Bearer fixture-"))

    app = FastAPI()
    app.include_router(build_router(service, fixture_auth))
    try:
        yield app, engine, at, config
    finally:
        engine.dispose()
        with admin.connect() as db:
            db.exec_driver_sql(f"DROP DATABASE {database} WITH (FORCE)")
        admin.dispose()


@contextmanager
def serve_on_loopback(app):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, log_level="error"))
    thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    try:
        deadline = monotonic() + 5
        while not server.started and monotonic() < deadline:
            sleep(0.01)
        assert server.started
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5)
        listener.close()
        assert not thread.is_alive()


@pytest.fixture
def client(runtime):
    with serve_on_loopback(runtime[0]) as url:
        with httpx.Client(base_url=url, trust_env=False, timeout=15) as session:
            yield session


def register(client, data=None, actor="pipeline"):
    return client.post(BASE, json=data or fixture_body(), headers=headers(actor))


def registered(client, data=None):
    response = register(client, data)
    assert response.status_code == 201, response.text
    return response.json()


def audit_rows(engine, ident):
    with engine.connect() as db:
        return db.execute(sa.select(audits).where(audits.c.run_id == UUID(ident))).mappings().all()


def object_count(store):
    return store.client.list_objects_v2(Bucket=store.bucket)["KeyCount"]


def test_pipeline_requires_service_token_before_payload(client, runtime, s3):
    before = object_count(s3[0])
    for actor in ({}, headers("human-creator"), headers("wrong-token"), {"Authorization": "pipeline"}):
        answer = client.post(BASE, headers=actor, content=b"{not-json")
        assert answer.status_code == 401 and answer.json() == {"code": "service_token_required"}
    assert register(client, actor="missing-create").status_code == 403
    assert object_count(s3[0]) == before
    with runtime[1].connect() as db:
        assert db.scalar(sa.select(sa.func.count()).select_from(runs)) == 0
    print("no token, wrong token and human bearer: HTTP 401 before parsing; no database/object writes")


def test_private_s3_download_one_committed_audit(client, runtime, s3):
    row = registered(client)
    assert row["started_by"] == str(PIPELINE) and row["report_file_id"] is not None
    assert not audit_rows(runtime[1], row["id"])
    reply = client.get(f"{BASE}/{row['id']}/report", headers=headers("read"))
    assert reply.status_code == 200, reply.text if reply.status_code != 200 else ""
    assert reply.headers["Cache-Control"] == "no-store"
    data = reply.json()
    parts = urlsplit(data["download_url"])
    query = parse_qs(parts.query)
    assert parts.scheme == "https" and parts.hostname == "127.0.0.1" and query["X-Amz-Expires"] == ["3600"]
    assert parts.path.endswith(f"/{ORG}/{SITE}/{row['report_file_id']}.html")
    issued = datetime.strptime(query["X-Amz-Date"][0], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    assert datetime.fromisoformat(data["expires_at"]) - issued == timedelta(hours=1)
    audit, = audit_rows(runtime[1], row["id"])
    assert audit["action"] == "calibration.artifact.download_link_issued"
    assert audit["report_file_id"] == UUID(row["report_file_id"]) and audit["details"] == {"expires_after_seconds": 3600}
    with s3[1].open(data["download_url"], timeout=8) as download:
        assert download.status == 200 and download.read() == REPORT
        assert download.headers["Content-Disposition"].startswith("attachment;")
    with pytest.raises(HTTPError) as exc:
        s3[1].open(urlunsplit((parts.scheme, parts.netloc, parts.path, "", "")), timeout=8)
    assert exc.value.code == 403
    evidence = {"s3_version": s3[2], "tls_verified": True, "signed_get_status": 200, "unsigned_get_status": 403,
                "lifetime_seconds": 3600, "audit_count_before": 0, "audit_count_after": 1,
                "report_sha256": sha256(REPORT).hexdigest(), "audit_fields": sorted(audit["details"])}
    if evidence_path := os.getenv("PROOF_STORAGE_EVIDENCE"):
        Path(evidence_path).write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"HTTPS native S3 signed GET 200 and unsigned 403; 3600 s; exactly one committed PG audit; sha256 {evidence['report_sha256']}")


def test_review_missing_note_http_422_leaves_run_unchanged(client, runtime):
    row = registered(client)
    path = f"{BASE}/{row['id']}/review"
    for body in ({"review_decision": "adopt"}, {"review_decision": "adopt", "review_note": " \t\n"}):
        reply = client.post(path, headers=headers("review"), json=body)
        assert reply.status_code == 422 and reply.json() == {"code": "calibration_request_invalid"}
    unchanged = client.get(f"{BASE}/{row['id']}", headers=headers("read")).json()
    assert unchanged["status"] == "succeeded" and unchanged["review_note"] is None
    assert audit_rows(runtime[1], row["id"]) == []
    print("missing and whitespace-only notes -> HTTP 422; succeeded row unchanged, zero audit writes")


@pytest.mark.parametrize("decision", ("adopt", "partial", "reject"))
def test_supported_review_decisions_persist_once(client, runtime, decision):
    row = registered(client)
    path = f"{BASE}/{row['id']}/review"
    payload = {"review_decision": decision, "review_note": "  已复核虚构数据与指标。  "}
    assert client.post(path, headers=headers("read"), json=payload).status_code == 403
    assert client.post(path, headers=headers("service-review"), json=payload).status_code == 401
    result = client.post(path, headers=headers("supervisor"), json=payload)
    assert result.status_code == 200 and result.json()["review_note"] == "已复核虚构数据与指标。"
    assert result.json()["review_decision"] == decision and result.json()["reviewed_by"] == str(REVIEWER)
    assert result.json()["status"] == "reviewed"
    assert client.post(path, headers=headers("review"), json=payload).status_code == 409
    audit, = audit_rows(runtime[1], row["id"])
    assert audit["action"] == "calibration.run.reviewed" and audit["details"] == {"decision": decision}


def test_list_kind_status_time_pagination_and_scope(client, runtime):
    app, engine, at, _ = runtime
    rows = [registered(client, fixture_body(kind="health"))]
    at[0] += timedelta(hours=2)
    rows.append(registered(client, fixture_body(kind="match", status="failed", report=None)))
    at[0] += timedelta(hours=2)
    rows.append(registered(client, fixture_body(kind="health")))
    selected = client.get(BASE, headers=headers("read"), params={"kind": "health", "status": "succeeded",
                          "from_at": AT.isoformat(), "to_at": at[0].isoformat()})
    assert [row["id"] for row in selected.json()["items"]] == [rows[0]["id"]]
    selected = client.get(BASE, headers=headers("read"), params={"limit": 2}).json()
    assert [row["id"] for row in selected["items"]] == [rows[2]["id"], rows[1]["id"]] and selected["next_offset"] == 2
    assert client.get(BASE, headers=headers("read"), params={"from_at": "2026-11-29T00:00:00"}).status_code == 422
    for outsider in ("foreign-org", "foreign-site"):
        assert client.get(BASE, headers=headers(outsider)).json() == {"items": [], "next_offset": None}
        for suffix in ("", "/report"):
            assert client.get(f"{BASE}/{rows[0]['id']}{suffix}", headers=headers(outsider)).status_code == 404
    assert client.get(BASE, headers=headers("admin")).status_code == 403
    with engine.begin() as db:
        db.execute(runs.update().where(runs.c.id == UUID(rows[0]["id"])).values(deleted_at=at[0]))
    assert client.get(f"{BASE}/{rows[0]['id']}", headers=headers("read")).status_code == 404
    assert audit_rows(engine, rows[0]["id"]) == []


def test_report_and_metadata_privacy_reject_without_writes(client, runtime, s3):
    count = object_count(s3[0])
    for payload in (b"{\"v\":\"fixture@example.test\"}", f"{{\"v\":\"{FIXTURE_NAME}\"}}".encode(),
                    b"{\"v\":\"fictional safe\",\"v\":\"ignored duplicate\"}"):
        body = fixture_body(report={"format": "json", "content_base64": b64encode(payload).decode()})
        reply = register(client, body)
        assert reply.status_code == 422 and reply.json() == {"code": "calibration_report_rejected"}
    assert register(client, fixture_body(config={"entry": "fixture@example.test"})).status_code == 422
    assert register(client, fixture_body(code_version="build-13800138000")).status_code == 422
    assert register(client, fixture_body(dataset_type="raw")).status_code == 422
    assert register(client, fixture_body(report=None)).status_code == 422
    assert register(client, fixture_body(report={"format": "html", "content_base64": "%x!y"})).status_code == 422
    with runtime[1].connect() as db:
        assert db.scalar(sa.select(sa.func.count()).select_from(runs)) == 0
    assert object_count(s3[0]) == count
    print("unsafe/duplicate reports, raw dataset, missing report, and invalid base64 rejected with zero stored reports or rows")


def test_audit_database_failure_withholds_link(client, runtime):
    row = registered(client)
    with runtime[1].begin() as db:
        db.exec_driver_sql("CREATE FUNCTION proof_audit_failure() RETURNS trigger LANGUAGE plpgsql "
                           "AS $$ BEGIN RAISE EXCEPTION 'proof audit outage'; END; $$")
        db.exec_driver_sql("CREATE TRIGGER proof_audit_block BEFORE INSERT ON cal_run_audit "
                           "FOR EACH ROW EXECUTE FUNCTION proof_audit_failure()")
    response = client.get(f"{BASE}/{row['id']}/report", headers=headers("read"))
    assert response.status_code == 503 and "download_url" not in response.json()
    assert audit_rows(runtime[1], row["id"]) == []
    print("real audit INSERT failure returns HTTP 503 without releasing the signed link")


def test_registered_run_finalizes_and_preserves_shadow_append(client, runtime):
    data = fixture_body(status="running", report=None)
    row = registered(client, data)
    assert row["status"] == "running" and row["report_file_id"] is None
    assert client.get(f"{BASE}/{row['id']}/report", headers=headers("read")).status_code == 404
    marker = str(uuid4())
    with runtime[1].begin() as db:
        db.execute(runs.update().where(runs.c.id == UUID(row["id"])).values(
            metrics_summary={"shadow_runs": {marker: {"completed_days": 14}}},
        ))
    final = data | {"status": "succeeded", "report": fixture_body()["report"], "metrics_summary": {"auc": 0.83}}
    updated = register(client, final)
    assert updated.status_code == 200, updated.text
    assert updated.json()["metrics_summary"] == {"auc": 0.83, "shadow_runs": {marker: {"completed_days": 14}}}
    assert register(client, final).status_code == 200
    assert register(client, final, actor="pipeline2").status_code == 404
    assert register(client, final | {"code_version": "another-version"}).status_code == 409


def test_same_run_concurrent_replay_commits_only_one_report_and_record(runtime, s3):
    before = object_count(s3[0])
    request = fixture_body()
    start = Barrier(6)
    with serve_on_loopback(runtime[0]) as url:
        def submit(_):
            with httpx.Client(base_url=url, trust_env=False, timeout=15) as client:
                start.wait(timeout=10)
                reply = register(client, request)
                return reply.status_code, reply.json()

        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(submit, range(6)))
    assert sorted(status for status, _ in results) == [200] * 5 + [201]
    assert len({body["report_file_id"] for _, body in results}) == 1 and object_count(s3[0]) == before + 1
    assert len({body["id"] for _, body in results}) == 1
    print("6 simultaneous same-run HTTP registrations returned one 201 and five idempotent 200, one distinct S3 object")


def test_migration_roundtrip_and_declared_fields(runtime):
    _, engine, _, config = runtime
    with engine.begin() as db:
        db.exec_driver_sql("CREATE TABLE upstream_shadow_fixture (id int PRIMARY KEY)")
        db.exec_driver_sql("INSERT INTO upstream_shadow_fixture VALUES (51)")
    for _ in range(2):
        command.check(config)
        columns = {column["name"] for column in sa.inspect(engine).get_columns("cal_run")}
        assert {"kind", "dataset_type", "dataset_hash", "config", "code_version", "metrics_summary", "recommendations",
                "report_file_id", "status", "review_decision", "review_note", "reviewed_by", "started_by"} <= columns
        command.downgrade(config, "base")
        assert not sa.inspect(engine).has_table("cal_run")
        with engine.connect() as db:
            assert db.exec_driver_sql("SELECT id FROM upstream_shadow_fixture").scalar_one() == 51
        command.upgrade(config, "head")
    print("two PostgreSQL/Alembic upgrade/downgrade passes and no schema drift; upstream kept intact")
