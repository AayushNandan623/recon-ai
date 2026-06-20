"""Add scan foreign keys and architecture indexes without deleting data.

Revision ID: 0002_integrity
Revises: 0001_baseline
"""

from alembic import op

revision = "0002_integrity"
down_revision = "0001_baseline"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # NOT VALID preserves legacy orphan rows while enforcing the constraints for
    # all new writes. Operators can validate after resolving reported orphans.
    op.execute(
        """
        DO $$ BEGIN
          IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_assets_last_scan_id_scan_runs') THEN
            ALTER TABLE assets ADD CONSTRAINT fk_assets_last_scan_id_scan_runs
              FOREIGN KEY (last_scan_id) REFERENCES scan_runs(id) NOT VALID;
          END IF;
          IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_asset_snapshots_scan_run_id_scan_runs') THEN
            ALTER TABLE asset_snapshots ADD CONSTRAINT fk_asset_snapshots_scan_run_id_scan_runs
              FOREIGN KEY (scan_run_id) REFERENCES scan_runs(id) NOT VALID;
          END IF;
          IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_findings_scan_run_id_scan_runs') THEN
            ALTER TABLE findings ADD CONSTRAINT fk_findings_scan_run_id_scan_runs
              FOREIGN KEY (scan_run_id) REFERENCES scan_runs(id) NOT VALID;
          END IF;
        END $$;
        """
    )
    op.execute("DROP INDEX IF EXISTS ix_assets_target_takeover")
    op.execute(
        "CREATE INDEX ix_assets_target_takeover ON assets (target_id, is_takeover_candidate) WHERE is_takeover_candidate = true"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_assets_target_is_new ON assets (target_id, is_new) WHERE is_new = true"
    )
    op.execute("DROP INDEX IF EXISTS ix_assets_score")
    op.execute("CREATE INDEX ix_assets_score ON assets (interest_score DESC)")
    op.execute("DROP INDEX IF EXISTS ix_scan_phases_run_id")
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_scan_phases_run_phase ON scan_phases (scan_run_id, phase_name)"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_scan_phases_run_phase")
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_scan_phases_run_id ON scan_phases (scan_run_id)"
    )
    op.execute("DROP INDEX IF EXISTS ix_assets_target_is_new")
    op.execute("DROP INDEX IF EXISTS ix_assets_target_takeover")
    op.execute(
        "CREATE INDEX ix_assets_target_takeover ON assets (target_id, is_takeover_candidate)"
    )
    op.execute("DROP INDEX IF EXISTS ix_assets_score")
    op.execute("CREATE INDEX ix_assets_score ON assets (interest_score)")
    op.execute(
        "ALTER TABLE findings DROP CONSTRAINT IF EXISTS fk_findings_scan_run_id_scan_runs"
    )
    op.execute(
        "ALTER TABLE asset_snapshots DROP CONSTRAINT IF EXISTS fk_asset_snapshots_scan_run_id_scan_runs"
    )
    op.execute(
        "ALTER TABLE assets DROP CONSTRAINT IF EXISTS fk_assets_last_scan_id_scan_runs"
    )
