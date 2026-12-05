"""Relational calibration runs and report issuance audit."""

from datetime import datetime
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Audited:
    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=sa.text("gen_random_uuid()"))
    org_id: Mapped[UUID]
    site_id: Mapped[UUID]
    created_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), server_default=sa.func.now())
    created_by: Mapped[UUID]
    updated_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), server_default=sa.func.now())
    deleted_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))


class CalibrationRun(Audited, Base):
    __tablename__ = "cal_run"
    __table_args__ = (
        sa.CheckConstraint("kind IN ('health','match','both')", name="ck_cal_run_kind"),
        sa.CheckConstraint("dataset_type IN ('synthetic','pseudonymized')", name="ck_cal_run_dataset_type"),
        sa.CheckConstraint("dataset_hash ~ '^[0-9a-f]{64}$'", name="ck_cal_run_dataset_hash"),
        sa.CheckConstraint("status IN ('running','succeeded','failed','reviewed','archived')", name="ck_cal_run_status"),
        sa.CheckConstraint("jsonb_typeof(config) = 'object' AND jsonb_typeof(metrics_summary) = 'object' "
                           "AND jsonb_typeof(recommendations) = 'object'", name="ck_cal_run_json_objects"),
        sa.CheckConstraint("(report_file_id IS NULL AND report_suffix IS NULL AND report_sha256 IS NULL) OR "
                           "(report_file_id IS NOT NULL AND report_suffix IS NOT NULL AND report_sha256 IS NOT NULL "
                           "AND report_suffix IN ('.html','.json','.csv','.parquet') AND report_sha256 ~ '^[0-9a-f]{64}$')",
                           name="ck_cal_run_report"),
        sa.CheckConstraint("status <> 'succeeded' OR report_file_id IS NOT NULL", name="ck_cal_run_success_report"),
        sa.CheckConstraint("(reviewed_by IS NULL AND reviewed_at IS NULL AND review_note IS NULL "
                           "AND review_decision IS NULL AND status <> 'reviewed') OR "
                           "(reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL AND review_note IS NOT NULL "
                           "AND length(btrim(review_note)) > 0 AND review_decision IS NOT NULL "
                           "AND review_decision IN ('adopt','partial','reject') AND status IN ('reviewed','archived'))",
                           name="ck_cal_run_review"),
        sa.Index("ix_cal_run_scope_time", "org_id", "site_id", sa.text("created_at DESC"), sa.text("id DESC"),
                 postgresql_where=sa.text("deleted_at IS NULL")),
    )

    kind: Mapped[str] = mapped_column(sa.String(6))
    dataset_type: Mapped[str] = mapped_column(sa.String(16))
    dataset_hash: Mapped[str] = mapped_column(sa.String(64))
    config: Mapped[dict] = mapped_column(JSONB)
    code_version: Mapped[str] = mapped_column(sa.String(128))
    metrics_summary: Mapped[dict] = mapped_column(JSONB)
    recommendations: Mapped[dict] = mapped_column(JSONB)
    report_file_id: Mapped[UUID | None]
    report_suffix: Mapped[str | None] = mapped_column(sa.String(8))
    report_sha256: Mapped[str | None] = mapped_column(sa.String(64))
    status: Mapped[str] = mapped_column(sa.String(10))
    review_decision: Mapped[str | None] = mapped_column(sa.String(8))
    review_note: Mapped[str | None] = mapped_column(sa.Text())
    reviewed_by: Mapped[UUID | None]
    reviewed_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    started_by: Mapped[UUID]


class CalibrationRunAudit(Audited, Base):
    __tablename__ = "cal_run_audit"

    run_id: Mapped[UUID] = mapped_column(sa.ForeignKey("cal_run.id"))
    action: Mapped[str] = mapped_column(sa.String(64))
    report_file_id: Mapped[UUID | None]
    details: Mapped[dict] = mapped_column(JSONB)


runs = CalibrationRun.__table__
audits = CalibrationRunAudit.__table__
