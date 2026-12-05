"""Three HTTP acceptance checks using only the installed Python dependencies."""

from datetime import datetime, timezone
from unittest.mock import MagicMock, Mock
from uuid import UUID

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from cal_api import build_router
from cal_models import audits
from cal_service import RUN_READ, RUN_REVIEW, CalibrationService, Principal
from calibration_storage.object_storage import DownloadAudit


BASE = "/api/admin/calibration/runs"
RUN_ID = UUID(int=1)
REPORT_ID = UUID(int=2)
READER = Principal(UUID(int=3), UUID(int=4), UUID(int=5), frozenset({RUN_READ, RUN_REVIEW}), "person")
HEADERS = {"Authorization": "Bearer fictional-reviewer"}
ISSUED_AT = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)


def application(service):
    def principal(request: Request):
        return READER if request.headers.get("Authorization") == HEADERS["Authorization"] else None

    app = FastAPI()
    app.include_router(build_router(service, principal))
    return app


def test_portable_post_without_service_token_returns_401():
    service = Mock(spec=CalibrationService)
    with TestClient(application(service)) as client:
        result = client.post(BASE, content=b"{")
        assert result.status_code == 401
        assert result.json() == {"code": "service_token_required"}
        service.register.assert_not_called()


def test_portable_review_without_note_returns_422():
    service = Mock(spec=CalibrationService)
    path = f"{BASE}/{RUN_ID}/review"
    with TestClient(application(service)) as client:
        for fields in ({}, {"review_note": " \t "}):
            result = client.post(path, headers=HEADERS, json={"review_decision": "adopt", **fields})
            assert result.status_code == 422
            assert result.json() == {"code": "calibration_request_invalid"}
        service.review.assert_not_called()


def test_portable_report_applies_one_audit_insert():
    database = MagicMock()
    connection = database.begin.return_value.__enter__.return_value
    read = Mock()
    read.mappings.return_value.one_or_none.return_value = {
        "id": RUN_ID, "org_id": READER.org_id, "site_id": READER.site_id,
        "report_file_id": REPORT_ID, "report_suffix": ".json",
    }
    connection.execute.side_effect = (read, None)
    storage = Mock()

    def sign(actor, artifact, *, audit):
        assert actor.id == READER.id and artifact.id == REPORT_ID
        assert (artifact.org_id, artifact.site_id) == (READER.org_id, READER.site_id)
        audit(DownloadAudit(actor.id, actor.org_id, actor.site_id, artifact.id, ISSUED_AT, 3600))
        return "https://reports.example.test/file?X-Amz-Date=20260115T120000Z&X-Amz-Expires=3600"

    storage.download_link.side_effect = sign
    service = CalibrationService(database, storage, names=None, clock=lambda: ISSUED_AT)
    with TestClient(application(service)) as client:
        result = client.get(f"{BASE}/{RUN_ID}/report", headers=HEADERS)
    assert result.status_code == 200 and result.json()["expires_in"] == 3600
    assert result.headers["cache-control"] == "no-store"
    assert len(connection.execute.call_args_list) == 2
    insert = connection.execute.call_args_list[-1].args[0]
    assert insert.is_insert and insert.table.name == audits.name
    values = insert.compile().params
    assert values["run_id"] == RUN_ID and values["report_file_id"] == REPORT_ID
    assert values["created_by"] == READER.id
    assert values["action"] == "calibration.artifact.download_link_issued"
    assert values["details"] == {"expires_after_seconds": 3600}
    database.begin.return_value.__exit__.assert_called_once_with(None, None, None)
