"""Create the calibration-run and audit tables using the original schema snapshot."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB


revision = "2257_calibration_runs"
down_revision = None
branch_labels = None
depends_on = None


def _audit_columns():
    return (
        sa.Column("id", sa.Uuid(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("org_id", sa.Uuid(), nullable=False),
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
    )


def upgrade():
    op.create_table(
        "cal_run",
        *_audit_columns(),
        sa.Column("kind", sa.String(6), nullable=False),
        sa.Column("dataset_type", sa.String(16), nullable=False),
        sa.Column("dataset_hash", sa.String(64), nullable=False),
        sa.Column("config", JSONB(), nullable=False),
        sa.Column("code_version", sa.String(128), nullable=False),
        sa.Column("metrics_summary", JSONB(), nullable=False),
        sa.Column("recommendations", JSONB(), nullable=False),
        sa.Column("report_file_id", sa.Uuid(), nullable=True),
        sa.Column("report_suffix", sa.String(8), nullable=True),
        sa.Column("report_sha256", sa.String(64), nullable=True),
        sa.Column("status", sa.String(10), nullable=False),
        sa.Column("review_decision", sa.String(8), nullable=True),
        sa.Column("review_note", sa.Text(), nullable=True),
        sa.Column("reviewed_by", sa.Uuid(), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("started_by", sa.Uuid(), nullable=False),
        sa.CheckConstraint("kind IN ('health','match','both')", name="ck_cal_run_kind"),
        sa.CheckConstraint("dataset_type IN ('synthetic','pseudonymized')", name="ck_cal_run_dataset_type"),
        sa.CheckConstraint("dataset_hash ~ '^[0-9a-f]{64}$'", name="ck_cal_run_dataset_hash"),
        sa.CheckConstraint("status IN ('running','succeeded','failed','reviewed','archived')",
                           name="ck_cal_run_status"),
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
    )
    op.create_index(
        "ix_cal_run_scope_time", "cal_run", ["org_id", "site_id", sa.text("created_at DESC"), sa.text("id DESC")],
        postgresql_where=sa.text("deleted_at IS NULL"),
    )
    op.create_table(
        "cal_run_audit",
        *_audit_columns(),
        sa.Column("run_id", sa.Uuid(), sa.ForeignKey("cal_run.id"), nullable=False),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("report_file_id", sa.Uuid(), nullable=True),
        sa.Column("details", JSONB(), nullable=False),
    )


def downgrade():
    connection = op.get_bind()
    if connection.scalar(sa.text("SELECT EXISTS (SELECT 1 FROM cal_run)")):
        raise RuntimeError("Export live calibration runs and audit history before removing this revision")
    op.drop_table("cal_run_audit")
    op.drop_table("cal_run")
