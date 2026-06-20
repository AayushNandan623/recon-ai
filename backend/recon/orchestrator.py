from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import select

from config import settings
from db.models import ScanPhase, ScanRun, Target
from db.session import async_session
from recon.change_detect import detect_all_changes
from recon.checkpoint import get_phase_statuses, set_phase_status
from recon.phases.ai import run_ai_phase
from recon.phases.dns import run_dns_phase
from recon.phases.http import run_http_phase
from recon.phases.scoring import run_scoring_phase
from recon.phases.subdomain import run_subdomain_phase
from recon.phases.tagging import run_tagging_phase
from recon.phases.takeover import run_takeover_phase
from utils.logging import bind_log_context, clear_log_context

log = structlog.get_logger()

PHASE_NAMES = ("subdomain", "dns", "http", "takeover", "tagging", "scoring", "ai")
TERMINAL_PHASE_STATUSES = {"complete", "skipped"}
ScanPhaseFn = Callable[..., Awaitable[dict[str, Any]]]


def _now_utc() -> datetime:
    return datetime.now(UTC)


def _artifacts_dir(target_id: int, scan_run_id: int) -> str:
    path = settings.artifacts_path / str(target_id) / str(scan_run_id)
    path.mkdir(parents=True, exist_ok=True)
    return str(path)


def _log_summary(result: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in result.items()
        if key not in {"results", "subdomains", "source_map"}
    }


async def _load_scan_context(scan_run_id: int) -> tuple[ScanRun | None, Target | None]:
    async with async_session() as session:
        scan_run = await session.get(ScanRun, scan_run_id)
        if scan_run is None:
            return None, None
        target = await session.get(Target, scan_run.target_id)
        return scan_run, target


async def _ensure_phase_rows(scan_run_id: int) -> None:
    async with async_session() as session:
        existing = (
            (
                await session.execute(
                    select(ScanPhase.phase_name).where(
                        ScanPhase.scan_run_id == scan_run_id
                    )
                )
            )
            .scalars()
            .all()
        )
        missing = [phase for phase in PHASE_NAMES if phase not in set(existing)]
        for phase_name in missing:
            session.add(
                ScanPhase(
                    scan_run_id=scan_run_id,
                    phase_name=phase_name,
                    status="pending",
                )
            )
        if missing:
            await session.commit()
            log.info(
                "scan_phase_rows_created",
                scan_run_id=scan_run_id,
                phases=missing,
            )


async def _mark_scan_running(scan_run_id: int, phase_name: str) -> None:
    async with async_session() as session:
        scan_run = await session.get(ScanRun, scan_run_id)
        if scan_run is None:
            log.warning("scan_missing_while_marking_running", scan_run_id=scan_run_id)
            return
        scan_run.status = "running"
        scan_run.current_phase = phase_name
        scan_run.completed_at = None
        scan_run.error_message = None
        await session.commit()


async def _set_current_phase(scan_run_id: int, phase_name: str) -> None:
    async with async_session() as session:
        scan_run = await session.get(ScanRun, scan_run_id)
        if scan_run is None:
            return
        scan_run.status = "running"
        scan_run.current_phase = phase_name
        await session.commit()


async def _get_phase_status(scan_run_id: int, phase_name: str) -> str:
    statuses = await get_phase_statuses(scan_run_id)
    return statuses.get(phase_name, "pending")


async def _record_takeover_count(scan_run_id: int, result: dict[str, Any]) -> None:
    findings_created = result.get("findings_created")
    if not isinstance(findings_created, int):
        return
    async with async_session() as session:
        scan_run = await session.get(ScanRun, scan_run_id)
        if scan_run is None:
            return
        scan_run.findings_created = findings_created
        await session.commit()


async def _finalize_scan(
    scan_run_id: int,
    target_id: int,
    status: str,
    *,
    phase_errors: list[str],
    phase_skips: list[str],
    degraded_phases: list[str],
    started_at: float,
) -> dict[str, Any]:
    duration_s = round(time.monotonic() - started_at, 3)
    error_message = "; ".join(phase_errors) if phase_errors else None
    completed_at = _now_utc()

    async with async_session() as session:
        scan_run = await session.get(ScanRun, scan_run_id)
        if scan_run is not None:
            scan_run.status = status
            scan_run.completed_at = completed_at
            scan_run.error_message = error_message
            if status in {"complete", "partial_success"}:
                scan_run.current_phase = "complete"

        target = await session.get(Target, target_id)
        if target is not None:
            target.last_scanned_at = completed_at

        await session.commit()

    summary = {
        "scan_run_id": scan_run_id,
        "target_id": target_id,
        "status": status,
        "duration_s": duration_s,
        "phase_errors": phase_errors,
        "phase_skips": phase_skips,
        "degraded_phases": degraded_phases,
    }
    log.info("scan_finalized", **summary)
    return summary


async def _run_phase(
    phase_name: str,
    phase_fn: ScanPhaseFn,
    *,
    target_id: int,
    scan_run_id: int,
    root_domains: list[str],
    artifacts_dir: str,
    subdomains: list[str] | None,
) -> dict[str, Any]:
    if phase_name == "subdomain":
        return await phase_fn(target_id, scan_run_id, root_domains, artifacts_dir)
    if phase_name == "dns":
        return await phase_fn(
            target_id,
            scan_run_id,
            root_domains=root_domains,
            subdomains=subdomains,
            artifacts_dir=artifacts_dir,
        )
    return await phase_fn(
        target_id,
        scan_run_id,
        root_domains=root_domains,
        artifacts_dir=artifacts_dir,
    )


async def run_scan(scan_run_id: int) -> dict[str, Any]:
    """
    Run one scan end-to-end in the deterministic recon order.

    Phase functions own their detailed progress counters. This orchestrator owns
    scan lifecycle, checkpoint resume, phase ordering, and final scan status.
    """
    started_at = time.monotonic()
    bind_log_context(scan_run_id=scan_run_id)

    try:
        scan_run, target = await _load_scan_context(scan_run_id)
        if scan_run is None:
            log.error("scan_run_missing", scan_run_id=scan_run_id)
            return {
                "scan_run_id": scan_run_id,
                "status": "failed",
                "error": "scan run not found",
            }
        if target is None:
            await _finalize_scan(
                scan_run_id,
                scan_run.target_id,
                "failed",
                phase_errors=[f"target {scan_run.target_id} not found"],
                phase_skips=[],
                degraded_phases=[],
                started_at=started_at,
            )
            return {
                "scan_run_id": scan_run_id,
                "target_id": scan_run.target_id,
                "status": "failed",
                "error": "target not found",
            }

        target_id = target.id
        root_domains = list(target.root_domains or [])
        artifacts_base = _artifacts_dir(target_id, scan_run_id)
        bind_log_context(target_id=target_id)
        await _ensure_phase_rows(scan_run_id)
        await _mark_scan_running(scan_run_id, PHASE_NAMES[0])

        log.info(
            "scan_started",
            scan_run_id=scan_run_id,
            target_id=target_id,
            root_domains=root_domains,
            artifacts_dir=artifacts_base,
        )

        phase_errors: list[str] = []
        phase_skips: list[str] = []
        degraded_phases: list[str] = []
        subdomains: list[str] | None = None
        subdomain_succeeded = False

        phases: tuple[tuple[str, ScanPhaseFn], ...] = (
            ("subdomain", run_subdomain_phase),
            ("dns", run_dns_phase),
            ("http", run_http_phase),
            ("takeover", run_takeover_phase),
            ("tagging", run_tagging_phase),
            ("scoring", run_scoring_phase),
            ("ai", run_ai_phase),
        )

        for phase_name, phase_fn in phases:
            checkpoint_status = await _get_phase_status(scan_run_id, phase_name)
            if checkpoint_status in TERMINAL_PHASE_STATUSES:
                log.info(
                    "phase_checkpoint_reused",
                    phase=phase_name,
                    status=checkpoint_status,
                )
                if phase_name == "subdomain" and checkpoint_status == "complete":
                    subdomain_succeeded = True
                if checkpoint_status == "skipped":
                    phase_skips.append(phase_name)
                continue

            await _set_current_phase(scan_run_id, phase_name)
            phase_started_at = time.monotonic()
            log.info("phase_started", phase=phase_name)

            try:
                result = await _run_phase(
                    phase_name,
                    phase_fn,
                    target_id=target_id,
                    scan_run_id=scan_run_id,
                    root_domains=root_domains,
                    artifacts_dir=artifacts_base,
                    subdomains=subdomains,
                )
            except asyncio.CancelledError:
                log.warning("scan_cancelled_for_retry", phase=phase_name)
                raise
            except Exception as exc:
                duration_s = round(time.monotonic() - phase_started_at, 3)
                error = f"{type(exc).__name__}: {exc}"
                await set_phase_status(
                    scan_run_id,
                    phase_name,
                    "failed",
                    error_message=error,
                )
                phase_errors.append(f"{phase_name}: {error}")
                log.error(
                    "phase_failed",
                    phase=phase_name,
                    duration_s=duration_s,
                    error=error,
                    exc_info=True,
                )
                if phase_name == "subdomain":
                    return await _finalize_scan(
                        scan_run_id,
                        target_id,
                        "failed",
                        phase_errors=phase_errors,
                        phase_skips=phase_skips,
                        degraded_phases=degraded_phases,
                        started_at=started_at,
                    )
                continue

            duration_s = round(time.monotonic() - phase_started_at, 3)
            phase_status = await _get_phase_status(scan_run_id, phase_name)
            if phase_status in {"pending", "running"}:
                await set_phase_status(
                    scan_run_id,
                    phase_name,
                    "complete",
                    result_summary=_log_summary(result),
                )
                phase_status = "complete"

            if phase_status == "failed":
                error = str(result.get("error") or f"{phase_name} phase failed")
                phase_errors.append(f"{phase_name}: {error}")
            elif phase_status == "skipped":
                phase_skips.append(phase_name)

            if result.get("partial_success"):
                degraded_phases.append(phase_name)

            if phase_name == "subdomain" and phase_status == "complete":
                subdomain_succeeded = True
                discovered = result.get("subdomains")
                if isinstance(discovered, list):
                    subdomains = [str(item) for item in discovered if item]

            if phase_name == "takeover":
                await _record_takeover_count(scan_run_id, result)

            log.info(
                "phase_finished",
                phase=phase_name,
                status=phase_status,
                duration_s=duration_s,
                summary=_log_summary(result),
            )

            if phase_name == "subdomain" and phase_status != "complete":
                if not phase_errors:
                    phase_errors.append("subdomain: no usable subdomains discovered")
                return await _finalize_scan(
                    scan_run_id,
                    target_id,
                    "failed",
                    phase_errors=phase_errors,
                    phase_skips=phase_skips,
                    degraded_phases=degraded_phases,
                    started_at=started_at,
                )

        if not subdomain_succeeded:
            phase_errors.append("subdomain: phase did not complete")
            final_status = "failed"
        elif phase_errors or degraded_phases:
            final_status = "partial_success"
        else:
            final_status = "complete"

        final_summary = await _finalize_scan(
            scan_run_id,
            target_id,
            final_status,
            phase_errors=phase_errors,
            phase_skips=phase_skips,
            degraded_phases=degraded_phases,
            started_at=started_at,
        )
        try:
            change_summary = await detect_all_changes(target_id, scan_run_id)
        except Exception as exc:
            change_summary = {"error": f"{type(exc).__name__}: {exc}"}
            log.error(
                "post_scan_change_detection_failed",
                scan_run_id=scan_run_id,
                target_id=target_id,
                error=change_summary["error"],
                exc_info=True,
            )
        final_summary["change_detection"] = change_summary
        return final_summary
    finally:
        clear_log_context()
