"""FastAPI boundary for pipeline registration, run discovery, and review."""

from base64 import b64decode
from binascii import Error as InvalidEncoding
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError, field_validator
from sqlalchemy.exc import SQLAlchemyError

from cal_service import RUN_CREATE, RunProblem, require


Kind = Literal["health", "match", "both"]
Status = Literal["running", "succeeded", "failed", "reviewed", "archived"]
MAX_REPORT_BYTES = 2_097_152
MAX_REQUEST_BYTES = 3_200_000


class ReportInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    format: Literal["html", "json", "csv", "parquet"]
    content_base64: str = Field(min_length=4, max_length=2_796_204)

    def decode(self):
        try:
            content = b64decode(self.content_base64, validate=True)
        except (ValueError, InvalidEncoding) as exc:
            raise RunProblem(422, "calibration_report_invalid") from exc
        if not 0 < len(content) <= MAX_REPORT_BYTES:
            raise RunProblem(422, "calibration_report_invalid")
        return f".{self.format}", content


class Registration(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: UUID | None = None
    kind: Kind
    dataset_type: Literal["synthetic", "pseudonymized"]
    dataset_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    config: dict[str, JsonValue] = Field(default_factory=dict)
    code_version: str = Field(min_length=1, max_length=128, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.+/-]*$")
    metrics_summary: dict[str, JsonValue] = Field(default_factory=dict)
    recommendations: dict[str, JsonValue] = Field(default_factory=dict)
    status: Literal["running", "succeeded", "failed"]
    report: ReportInput | None = None


class Review(BaseModel):
    model_config = ConfigDict(extra="forbid")
    review_decision: Literal["adopt", "partial", "reject"]
    review_note: str = Field(min_length=1, max_length=4000)

    @field_validator("review_note", mode="before")
    @classmethod
    def clean(cls, value):
        return value.strip() if isinstance(value, str) else value


class RunRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def handle(request):
            try:
                return await handler(request)
            except RunProblem as exc:
                return JSONResponse({"code": exc.code}, status_code=exc.status)
            except (RequestValidationError, ValidationError):
                return JSONResponse({"code": "calibration_request_invalid"}, status_code=422)
            except SQLAlchemyError:
                return JSONResponse({"code": "calibration_storage_unavailable"}, status_code=503)

        return handle


async def read_registration(request):
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_REQUEST_BYTES:
            raise RunProblem(413, "calibration_request_too_large")
    return Registration.model_validate_json(body)


def build_router(service, resolve_actor):
    router = APIRouter(prefix="/api/admin/calibration/runs", route_class=RunRoute, tags=["calibration-runs"])

    def pipeline(actor=Depends(resolve_actor)):
        require(actor, RUN_CREATE, "service")
        return actor

    @router.post("", status_code=201, responses={200: {"description": "Existing run updated or replayed"},
                                                401: {"description": "Service credential required"}})
    async def register(request: Request, actor=Depends(pipeline)):
        payload = await read_registration(request)
        report = payload.report.decode() if payload.report is not None else None
        data = payload.model_dump(exclude={"id", "report"})
        row, created = await run_in_threadpool(service.register, actor, payload.id, data, report)
        return JSONResponse(jsonable_encoder(row), status_code=201 if created else 200)

    @router.get("")
    def list_runs(actor=Depends(resolve_actor), kind: Kind | None = None, status: Status | None = None,
                  from_at: datetime | None = None, to_at: datetime | None = None,
                  limit: Annotated[int, Query(ge=1, le=100)] = 50, offset: Annotated[int, Query(ge=0)] = 0):
        return service.list(actor, kind=kind, status=status, from_at=from_at, to_at=to_at, limit=limit, offset=offset)

    @router.get("/{id}")
    def detail(id: UUID, actor=Depends(resolve_actor)):
        return service.detail(actor, id)

    @router.get("/{id}/report")
    def report(id: UUID, response: Response, actor=Depends(resolve_actor)):
        response.headers["Cache-Control"] = "no-store"
        return service.report(actor, id)

    @router.post("/{id}/review")
    def review(id: UUID, body: Review, actor=Depends(resolve_actor)):
        return service.review(actor, id, body.review_decision, body.review_note)

    return router
