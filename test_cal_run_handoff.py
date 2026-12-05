"""Run source-to-storage and IAM/ORM handoff checks against the isolated service."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import UUID

from alembic import command
import httpx
import pytest
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from cal_models import runs
from test_cal_run import (
    BASE, ORG, SITE, PIPELINE, REVIEWER, audit_rows, client, fixture_body, headers,
    register, registered, runtime, s3,
)


def test_record_metadata_and_role_contract(client, runtime):
    engine = runtime[1]
    inspector = sa.inspect(engine)
    columns = {column["name"]: column for column in inspector.get_columns("cal_run")}
    assert set(columns) == {
        "id", "org_id", "site_id", "created_at", "created_by", "updated_at", "deleted_at",
        "kind", "dataset_type", "dataset_hash", "config", "code_version", "metrics_summary",
        "recommendations", "report_file_id", "report_suffix", "report_sha256", "status", "review_decision",
        "review_note", "reviewed_by", "reviewed_at", "started_by",
    }
    assert all(isinstance(columns[name]["type"], JSONB) and not columns[name]["nullable"]
               for name in ("config", "metrics_summary", "recommendations"))
    assert len(inspector.get_indexes("cal_run")) == 1
    assert inspector.get_indexes("cal_run")[0]["name"] == "ix_cal_run_scope_time"

    body = fixture_body(dataset_type="pseudonymized")
    row = registered(client, body)
    assert (row["org_id"], row["site_id"], row["started_by"], row["created_by"]) == tuple(
        str(person) for person in (ORG, SITE, PIPELINE, PIPELINE)
    )
    for field in ("id", "kind", "dataset_type", "dataset_hash", "config", "code_version",
                  "metrics_summary", "recommendations", "status"):
        assert row[field] == body[field]
    assert row["review_decision"] is None and row["review_note"] is None and row["reviewed_by"] is None

    for actor in ("human-creator", "supervisor", "read"):
        detail = client.get(f"{BASE}/{row['id']}", headers=headers(actor))
        assert detail.status_code == 200 and detail.json() == row
    assert client.get(f"{BASE}/{row['id']}", headers=headers("admin")).status_code == 403
    assert client.get(f"{BASE}/{row['id']}", headers=headers("foreign-site")).status_code == 404
    assert client.get(f"{BASE}/{row['id']}").status_code == 401
    assert register(client, actor="human-creator").status_code == 401

    path = f"{BASE}/{row['id']}/review"
    decision = {"review_decision": "partial", "review_note": "保留虚构候选的观察项。"}
    for actor in ("human-creator", "read", "admin"):
        assert client.post(path, headers=headers(actor), json=decision).status_code == 403
    assert not audit_rows(engine, row["id"])
    reviewed = client.post(path, headers=headers("supervisor"), json=decision)
    assert reviewed.status_code == 200 and reviewed.json()["reviewed_by"] == str(REVIEWER)
    assert reviewed.json()["status"] == "reviewed"
    assert len(audit_rows(engine, row["id"])) == 1
    listed = client.get(BASE, headers=headers("read"), params={"kind": "both", "status": "reviewed"})
    assert listed.status_code == 200 and listed.json() == {"items": [reviewed.json()], "next_offset": None}
    print(f"{len(columns)} PostgreSQL columns, three JSONB fields, and the four standard S2-IAM roles verified end to end")


def test_two_reviewers_commit_a_single_decision_and_audit(client, runtime):
    row = registered(client)
    actions = [("supervisor", "adopt"), ("review", "reject")]
    start = Barrier(len(actions))

    def submit(action):
        actor, decision = action
        with httpx.Client(base_url=str(client.base_url), trust_env=False, timeout=15) as requester:
            start.wait(timeout=5)
            result = requester.post(f"{BASE}/{row['id']}/review", headers=headers(actor),
                                    json={"review_decision": decision, "review_note": "虚构并发复核。"})
            return result.status_code, decision

    with ThreadPoolExecutor(max_workers=len(actions)) as pool:
        results = list(pool.map(submit, actions))
    assert sorted(status for status, _ in results) == [200, 409]
    winner = next(decision for status, decision in results if status == 200)
    audit, = audit_rows(runtime[1], row["id"])
    assert audit["details"] == {"decision": winner}
    assert client.get(f"{BASE}/{row['id']}", headers=headers("read")).json()["review_decision"] == winner
    print("Two simultaneous review requests produced one HTTP 200, one HTTP 409, and one committed review audit")


def test_migration_downgrade_preserves_live_records_and_audit(client, runtime):
    engine, config = runtime[1], runtime[3]
    row = registered(client)
    result = client.get(f"{BASE}/{row['id']}/report", headers=headers("read"))
    assert result.status_code == 200
    command.check(config)
    with pytest.raises(RuntimeError, match="Export live calibration runs"):
        command.downgrade(config, "base")
    assert sa.inspect(engine).has_table("cal_run")
    assert sa.inspect(engine).has_table("cal_run_audit")
    with engine.connect() as db:
        assert db.scalar(sa.select(runs.c.id).where(runs.c.id == UUID(row["id"]))) == UUID(row["id"])
        assert db.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one() == "2257_calibration_runs"
    assert len(audit_rows(engine, row["id"])) == 1
    print("Downgrade with live rows left the revision, calibration run, and download audit intact")
