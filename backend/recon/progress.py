from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from db.models import ScanPhase, ScanRun, Target
from db.session import async_session

log = structlog.get_logger()

POLL_INTERVAL_SECONDS = 1.0
HEARTBEAT_INTERVAL_SECONDS = 15.0
TARGET_SCAN_LIMIT = 20

TERMINAL_SCAN_STATUSES = {"complete", "failed", "partial_success", "cancelled"}
COMPLETED_PHASE_STATUSES = {"complete", "skipped"}

DisconnectCheck = Callable[[], Awaitable[bool]]
ProgressSnapshot = dict[str, Any]
ProgressEvent = dict[str, Any]


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.isoformat()


def _phase_payload(phase: ScanPhase) -> dict[str, Any]:
    return {
        "phase_name": phase.phase_name,
        "status": phase.status,
        "started_at": _iso(phase.started_at),
        "completed_at": _iso(phase.completed_at),
        "items_processed": phase.items_processed,
        "items_total": phase.items_total,
        "error_message": phase.error_message,
        "result_summary": phase.result_summary,
    }


def _snapshot_from_rows(scan: ScanRun, phases: list[ScanPhase]) -> ProgressSnapshot:
    phase_payloads = [_phase_payload(phase) for phase in phases]
    completed_phases = [
        phase["phase_name"]
        for phase in phase_payloads
        if phase["status"] in COMPLETED_PHASE_STATUSES
    ]
    failed_phases = [
        phase["phase_name"] for phase in phase_payloads if phase["status"] == "failed"
    ]
    phase_timestamps = {
        phase["phase_name"]: {
            "started_at": phase["started_at"],
            "completed_at": phase["completed_at"],
        }
        for phase in phase_payloads
    }

    return {
        "scan_id": scan.id,
        "target_id": scan.target_id,
        "status": scan.status,
        "current_phase": scan.current_phase,
        "completed_phases": completed_phases,
        "failed_phases": failed_phases,
        "timestamps": {
            "created_at": _iso(scan.created_at),
            "completed_at": _iso(scan.completed_at),
            "phases": phase_timestamps,
        },
        "error_message": scan.error_message,
        "phases": phase_payloads,
    }


async def scan_exists(scan_id: int) -> bool:
    async with async_session() as session:
        return await session.get(ScanRun, scan_id) is not None


async def target_exists(target_id: int) -> bool:
    async with async_session() as session:
        return await session.get(Target, target_id) is not None


async def get_scan_progress(scan_id: int) -> ProgressSnapshot | None:
    try:
        async with async_session() as session:
            scan = await session.get(ScanRun, scan_id)
            if scan is None:
                return None
            phases = (
                await session.execute(
                    select(ScanPhase)
                    .where(ScanPhase.scan_run_id == scan_id)
                    .order_by(ScanPhase.id.asc())
                )
            ).scalars().all()
            return _snapshot_from_rows(scan, list(phases))
    except SQLAlchemyError as exc:
        log.error(
            "scan_progress_load_failed",
            scan_id=scan_id,
            error=str(exc),
            error_type=type(exc).__name__,
            exc_info=True,
        )
        raise


async def get_target_progress(target_id: int) -> list[ProgressSnapshot]:
    try:
        async with async_session() as session:
            scans = (
                await session.execute(
                    select(ScanRun)
                    .where(ScanRun.target_id == target_id)
                    .order_by(ScanRun.created_at.desc(), ScanRun.id.desc())
                    .limit(TARGET_SCAN_LIMIT)
                )
            ).scalars().all()
            if not scans:
                return []

            scan_ids = [scan.id for scan in scans]
            phases = (
                await session.execute(
                    select(ScanPhase)
                    .where(ScanPhase.scan_run_id.in_(scan_ids))
                    .order_by(ScanPhase.scan_run_id.asc(), ScanPhase.id.asc())
                )
            ).scalars().all()

        phases_by_scan: dict[int, list[ScanPhase]] = {
            scan_id: [] for scan_id in scan_ids
        }
        for phase in phases:
            phases_by_scan.setdefault(phase.scan_run_id, []).append(phase)

        return [
            _snapshot_from_rows(scan, phases_by_scan.get(scan.id, [])) for scan in scans
        ]
    except SQLAlchemyError as exc:
        log.error(
            "target_progress_load_failed",
            target_id=target_id,
            error=str(exc),
            error_type=type(exc).__name__,
            exc_info=True,
        )
        raise


def _phase_map(snapshot: ProgressSnapshot | None) -> dict[str, dict[str, Any]]:
    if snapshot is None:
        return {}
    return {
        str(phase["phase_name"]): phase
        for phase in snapshot.get("phases", [])
        if phase.get("phase_name")
    }


def _event(
    event_type: str,
    snapshot: ProgressSnapshot,
    *,
    phase: str | None = None,
    status: str | None = None,
    timestamp: str | None = None,
) -> ProgressEvent:
    payload: ProgressEvent = {
        "type": event_type,
        "scan_id": snapshot["scan_id"],
        "target_id": snapshot["target_id"],
        "status": status or snapshot["status"],
        "current_phase": snapshot["current_phase"],
        "completed_phases": snapshot["completed_phases"],
        "failed_phases": snapshot["failed_phases"],
        "timestamps": snapshot["timestamps"],
        "progress": snapshot,
        "timestamp": timestamp or _now_iso(),
    }
    if phase is not None:
        payload["phase"] = phase
    return payload


def _transition_events(
    previous: ProgressSnapshot | None,
    current: ProgressSnapshot,
) -> list[ProgressEvent]:
    if previous is None:
        return [_event("scan_snapshot", current)]

    events: list[ProgressEvent] = []
    previous_status = previous["status"]
    current_status = current["status"]

    if previous_status == "queued" and current_status == "running":
        events.append(
            _event(
                "scan_started",
                current,
                timestamp=current["timestamps"].get("created_at") or _now_iso(),
            )
        )

    previous_phases = _phase_map(previous)
    current_phases = _phase_map(current)
    for phase_name, phase in current_phases.items():
        old_status = previous_phases.get(phase_name, {}).get("status")
        new_status = phase["status"]
        if old_status != "running" and new_status == "running":
            events.append(
                _event(
                    "phase_started",
                    current,
                    phase=phase_name,
                    status=new_status,
                    timestamp=phase.get("started_at") or _now_iso(),
                )
            )
        elif (
            old_status not in COMPLETED_PHASE_STATUSES
            and new_status in COMPLETED_PHASE_STATUSES
        ):
            events.append(
                _event(
                    "phase_completed",
                    current,
                    phase=phase_name,
                    status=new_status,
                    timestamp=phase.get("completed_at") or _now_iso(),
                )
            )
        elif old_status != "failed" and new_status == "failed":
            events.append(
                _event(
                    "phase_failed",
                    current,
                    phase=phase_name,
                    status=new_status,
                    timestamp=phase.get("completed_at") or _now_iso(),
                )
            )

    if (
        previous_status not in TERMINAL_SCAN_STATUSES
        and current_status in TERMINAL_SCAN_STATUSES
    ):
        events.append(
            _event(
                "scan_completed",
                current,
                timestamp=current["timestamps"].get("completed_at") or _now_iso(),
            )
        )

    return events


async def stream_scan_progress(
    scan_id: int,
    *,
    is_disconnected: DisconnectCheck | None = None,
) -> AsyncIterator[ProgressEvent]:
    previous: ProgressSnapshot | None = None
    sequence = 0
    last_heartbeat_at = time.monotonic()

    while True:
        if is_disconnected is not None and await is_disconnected():
            log.info("scan_progress_listener_disconnected", scan_id=scan_id)
            return

        snapshot = await get_scan_progress(scan_id)
        if snapshot is None:
            log.info("scan_progress_missing_scan", scan_id=scan_id)
            return

        events = _transition_events(previous, snapshot)
        if (
            not events
            and time.monotonic() - last_heartbeat_at >= HEARTBEAT_INTERVAL_SECONDS
        ):
            events = [_event("heartbeat", snapshot)]

        for event in events:
            sequence += 1
            event["id"] = f"scan:{scan_id}:{sequence}"
            yield event
        if events:
            last_heartbeat_at = time.monotonic()

        previous = snapshot
        if snapshot["status"] in TERMINAL_SCAN_STATUSES:
            return

        await asyncio.sleep(POLL_INTERVAL_SECONDS)


async def stream_target_progress(
    target_id: int,
    *,
    is_disconnected: DisconnectCheck | None = None,
) -> AsyncIterator[ProgressEvent]:
    previous_by_scan: dict[int, ProgressSnapshot] = {}
    sequence = 0
    last_heartbeat_at = time.monotonic()

    while True:
        if is_disconnected is not None and await is_disconnected():
            log.info("target_progress_listener_disconnected", target_id=target_id)
            return

        snapshots = await get_target_progress(target_id)
        current_by_scan = {snapshot["scan_id"]: snapshot for snapshot in snapshots}
        events: list[ProgressEvent] = []

        for snapshot in snapshots:
            events.extend(
                _transition_events(previous_by_scan.get(snapshot["scan_id"]), snapshot)
            )

        if (
            not events
            and time.monotonic() - last_heartbeat_at >= HEARTBEAT_INTERVAL_SECONDS
        ):
            events = [
                {
                    "type": "heartbeat",
                    "target_id": target_id,
                    "timestamp": _now_iso(),
                }
            ]

        for event in events:
            sequence += 1
            event["id"] = f"target:{target_id}:{sequence}"
            yield event
        if events:
            last_heartbeat_at = time.monotonic()

        previous_by_scan = current_by_scan
        await asyncio.sleep(POLL_INTERVAL_SECONDS)
