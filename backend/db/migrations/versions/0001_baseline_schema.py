"""Baseline the pre-Alembic RECONAI schema.

Revision ID: 0001_baseline
Revises: None
"""

from alembic import context, op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.dialects import postgresql

revision = "0001_baseline"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Legacy installations were created by Base.metadata.create_all. Treat those
    # tables as the baseline; the next revision remediates their drift.
    if (
        not context.is_offline_mode()
        and "targets" in inspect(op.get_bind()).get_table_names()
    ):
        return

    op.create_table(
        "targets",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("root_domains", postgresql.ARRAY(sa.String()), nullable=False),
        sa.Column("program_url", sa.String(500), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("scan_interval_hours", sa.Integer(), nullable=False),
        sa.Column("last_scanned_at", sa.DateTime(timezone=True)),
        sa.Column("asset_count", sa.Integer(), nullable=False),
        sa.Column("alive_count", sa.Integer(), nullable=False),
        sa.Column("finding_count", sa.Integer(), nullable=False),
        sa.Column("open_finding_count", sa.Integer(), nullable=False),
    )
    op.create_index("ix_targets_status", "targets", ["status"])

    op.create_table(
        "scan_runs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "target_id", sa.Integer(), sa.ForeignKey("targets.id"), nullable=False
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column("triggered_by", sa.String(40), nullable=False),
        sa.Column("status", sa.String(30), nullable=False),
        sa.Column("current_phase", sa.String(50), nullable=False),
        sa.Column("error_message", sa.Text()),
        sa.Column("subdomains_found", sa.Integer(), nullable=False),
        sa.Column("assets_new", sa.Integer(), nullable=False),
        sa.Column("assets_changed", sa.Integer(), nullable=False),
        sa.Column("assets_gone", sa.Integer(), nullable=False),
        sa.Column("findings_created", sa.Integer(), nullable=False),
        sa.Column("ai_summary", sa.Text()),
    )
    op.create_index("ix_scan_runs_target_status", "scan_runs", ["target_id", "status"])

    op.create_table(
        "scan_phases",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "scan_run_id", sa.Integer(), sa.ForeignKey("scan_runs.id"), nullable=False
        ),
        sa.Column("phase_name", sa.String(50), nullable=False),
        sa.Column("status", sa.String(30), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column("items_processed", sa.Integer(), nullable=False),
        sa.Column("items_total", sa.Integer(), nullable=False),
        sa.Column("error_message", sa.Text()),
        sa.Column("result_summary", postgresql.JSONB()),
        sa.UniqueConstraint("scan_run_id", "phase_name", name="uq_scan_phase"),
    )
    op.create_index(
        "ix_scan_phases_run_phase", "scan_phases", ["scan_run_id", "phase_name"]
    )

    op.create_table(
        "assets",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "target_id", sa.Integer(), sa.ForeignKey("targets.id"), nullable=False
        ),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "last_scan_id",
            sa.Integer(),
            sa.ForeignKey("scan_runs.id", name="fk_assets_last_scan_id_scan_runs"),
        ),
        sa.Column("asset_type", sa.String(30), nullable=False),
        sa.Column("value", sa.String(500), nullable=False),
        sa.Column("is_alive", sa.Boolean(), nullable=False),
        sa.Column("is_new", sa.Boolean(), nullable=False),
        sa.Column("a_records", postgresql.ARRAY(sa.String()), nullable=False),
        sa.Column("aaaa_records", postgresql.ARRAY(sa.String()), nullable=False),
        sa.Column("cname", sa.String(500), nullable=False),
        sa.Column("cname_chain", postgresql.ARRAY(sa.String()), nullable=False),
        sa.Column("mx_records", postgresql.ARRAY(sa.String()), nullable=False),
        sa.Column("ns_records", postgresql.ARRAY(sa.String()), nullable=False),
        sa.Column("txt_records", postgresql.ARRAY(sa.String()), nullable=False),
        sa.Column("dns_resolves", sa.Boolean(), nullable=False),
        sa.Column("asn", sa.String(50), nullable=False),
        sa.Column("asn_org", sa.String(255), nullable=False),
        sa.Column("cloud_provider", sa.String(50), nullable=False),
        sa.Column("cdn", sa.String(50), nullable=False),
        sa.Column("http_status", sa.Integer()),
        sa.Column("https_status", sa.Integer()),
        sa.Column("http_title", sa.String(500), nullable=False),
        sa.Column("https_title", sa.String(500), nullable=False),
        sa.Column("http_server", sa.String(255), nullable=False),
        sa.Column("technologies", postgresql.ARRAY(sa.String()), nullable=False),
        sa.Column("redirect_chain", postgresql.ARRAY(sa.String()), nullable=False),
        sa.Column("response_hash", sa.String(64), nullable=False),
        sa.Column("has_login_panel", sa.Boolean(), nullable=False),
        sa.Column("has_admin_panel", sa.Boolean(), nullable=False),
        sa.Column("is_takeover_candidate", sa.Boolean(), nullable=False),
        sa.Column("takeover_service", sa.String(100), nullable=False),
        sa.Column("takeover_confidence", sa.String(20), nullable=False),
        sa.Column("takeover_evidence", sa.Text(), nullable=False),
        sa.Column("takeover_status", sa.String(20), nullable=False),
        sa.Column("tags", postgresql.ARRAY(sa.String()), nullable=False),
        sa.Column("interest_score", sa.Integer(), nullable=False),
        sa.Column("ai_priority_score", sa.Integer()),
        sa.Column("ai_explanation", sa.Text()),
        sa.Column("sources", postgresql.ARRAY(sa.String()), nullable=False),
        sa.Column("source_count", sa.Integer(), nullable=False),
        sa.UniqueConstraint("target_id", "asset_type", "value", name="uq_asset"),
    )
    op.create_index("ix_assets_target_alive", "assets", ["target_id", "is_alive"])
    op.execute(
        "CREATE INDEX ix_assets_target_takeover ON assets (target_id, is_takeover_candidate) WHERE is_takeover_candidate = true"
    )
    op.execute(
        "CREATE INDEX ix_assets_target_is_new ON assets (target_id, is_new) WHERE is_new = true"
    )
    op.execute("CREATE INDEX ix_assets_score ON assets (interest_score DESC)")
    op.create_index("ix_assets_tags", "assets", ["tags"], postgresql_using="gin")
    op.create_index("ix_assets_sources", "assets", ["sources"], postgresql_using="gin")

    op.create_table(
        "asset_snapshots",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("asset_id", sa.Integer(), sa.ForeignKey("assets.id"), nullable=False),
        sa.Column(
            "scan_run_id",
            sa.Integer(),
            sa.ForeignKey(
                "scan_runs.id",
                name="fk_asset_snapshots_scan_run_id_scan_runs",
            ),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_alive", sa.Boolean(), nullable=False),
        sa.Column("a_records", postgresql.ARRAY(sa.String()), nullable=False),
        sa.Column("cname", sa.String(500), nullable=False),
        sa.Column("http_status", sa.Integer()),
        sa.Column("https_status", sa.Integer()),
        sa.Column("http_title", sa.String(500), nullable=False),
        sa.Column("technologies", postgresql.ARRAY(sa.String()), nullable=False),
        sa.Column("is_takeover_candidate", sa.Boolean(), nullable=False),
        sa.Column("cloud_provider", sa.String(50), nullable=False),
        sa.Column("response_hash", sa.String(64), nullable=False),
    )
    op.create_index(
        "ix_snapshots_asset_scan", "asset_snapshots", ["asset_id", "scan_run_id"]
    )

    op.create_table(
        "asset_relations",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "source_asset_id", sa.Integer(), sa.ForeignKey("assets.id"), nullable=False
        ),
        sa.Column(
            "target_asset_id", sa.Integer(), sa.ForeignKey("assets.id"), nullable=False
        ),
        sa.Column("relation_type", sa.String(50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "source_asset_id", "relation_type", name="uq_asset_relation"
        ),
    )

    op.create_table(
        "findings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "target_id", sa.Integer(), sa.ForeignKey("targets.id"), nullable=False
        ),
        sa.Column("asset_id", sa.Integer(), sa.ForeignKey("assets.id"), nullable=False),
        sa.Column(
            "scan_run_id",
            sa.Integer(),
            sa.ForeignKey("scan_runs.id", name="fk_findings_scan_run_id_scan_runs"),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finding_type", sa.String(50), nullable=False),
        sa.Column("title", sa.String(500), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("confidence", sa.String(20), nullable=False),
        sa.Column("asset_value", sa.String(500), nullable=False),
        sa.Column("evidence", postgresql.JSONB()),
        sa.Column("reproduction_steps", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("ai_explanation", sa.Text()),
        sa.Column("ai_priority_score", sa.Integer()),
        sa.Column("ai_bounty_likelihood", sa.String(20)),
        sa.Column("ai_suggested_action", sa.Text()),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.Column("is_new", sa.Boolean(), nullable=False),
        sa.UniqueConstraint("target_id", "asset_id", "finding_type", name="uq_finding"),
    )
    op.create_index("ix_findings_target_status", "findings", ["target_id", "status"])
    op.create_index(
        "ix_findings_target_type", "findings", ["target_id", "finding_type"]
    )
    op.create_index("ix_findings_priority", "findings", ["ai_priority_score"])


def downgrade() -> None:
    # Baseline may represent a pre-existing production database. Never drop it.
    pass
