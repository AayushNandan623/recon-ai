from datetime import UTC, datetime
from typing import Any, Literal

import structlog
from sqlalchemy import select

from db.models import ScanPhase, ScanRun
from db.session import async_session

log = structlog.get_logger()

PhaseStatus = Literal["pending", "running", "complete", "failed", "skipped"]


def now_utc() -> datetime:
    return datetime.now(UTC)


async def set_scan_status(
    scan_run_id: int,
    status: str,
    *,
    current_phase: str | None = None,
    error_message: str | None = None,
) -> bool:
    async with async_session() as session:
        scan = await session.get(ScanRun, scan_run_id)
        if not scan:
            log.warning("checkpoint_scan_missing", scan_run_id=scan_run_id)
            return False
        scan.status = status
        if current_phase is not None:
            scan.current_phase = current_phase
        if error_message is not None:
            scan.error_message = error_message[:4000]
        if status in {"complete", "failed", "partial_success", "cancelled"}:
            scan.completed_at = now_utc()
        await session.commit()
        return True


async def set_phase_status(
    scan_run_id: int,
    phase_name: str,
    status: PhaseStatus,
    *,
    items_processed: int | None = None,
    items_total: int | None = None,
    result_summary: dict[str, Any] | None = None,
    error_message: str | None = None,
) -> bool:
    async with async_session() as session:
        phase = (
            await session.execute(
                select(ScanPhase)
                .where(ScanPhase.scan_run_id == scan_run_id)
                .where(ScanPhase.phase_name == phase_name)
            )
        ).scalar_one_or_none()
        if not phase:
            log.warning(
                "checkpoint_phase_missing",
                scan_run_id=scan_run_id,
                phase_name=phase_name,
            )
            return False

        phase.status = status
        if status == "running" and phase.started_at is None:
            phase.started_at = now_utc()
        if status in {"complete", "failed", "skipped"}:
            phase.completed_at = now_utc()
        if items_processed is not None:
            phase.items_processed = items_processed
        if items_total is not None:
            phase.items_total = items_total
        if result_summary is not None:
            phase.result_summary = result_summary
        if error_message is not None:
            phase.error_message = error_message[:4000]
        await session.commit()
        return True


async def get_phase_statuses(scan_run_id: int) -> dict[str, str]:
    async with async_session() as session:
        phases = (
            await session.execute(
                select(ScanPhase)
                .where(ScanPhase.scan_run_id == scan_run_id)
                .order_by(ScanPhase.id)
            )
        ).scalars().all()
    return {phase.phase_name: phase.status for phase in phases}
