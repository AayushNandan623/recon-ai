import json
from datetime import datetime

import redis.asyncio as redis
from sqlalchemy import select

from config import settings
from db.models import ScanPhase, ScanRun
from db.session import async_session


def _channel(scan_run_id: int) -> str:
    return f"scan:{scan_run_id}:progress"


async def publish(scan_run_id: int, event: dict) -> None:
    event = {"ts": datetime.utcnow().isoformat(), **event}
    try:
        client = redis.from_url(settings.redis_url, decode_responses=True)
        await client.publish(_channel(scan_run_id), json.dumps(event, default=str))
        await client.aclose()
    except Exception:
        pass


async def phase_started(scan_run_id: int, phase_name: str) -> None:
    async with async_session() as session:
        phase = (
            await session.execute(
                select(ScanPhase)
                .where(ScanPhase.scan_run_id == scan_run_id)
                .where(ScanPhase.phase_name == phase_name)
            )
        ).scalar_one_or_none()
        if phase:
            phase.status = "running"
            phase.started_at = datetime.utcnow()
        scan = await session.get(ScanRun, scan_run_id)
        if scan:
            scan.status = "running"
            scan.current_phase = phase_name
        await session.commit()
    await publish(scan_run_id, {"type": "phase_started", "phase": phase_name})


async def phase_done(scan_run_id: int, phase_name: str, summary: dict | None = None) -> None:
    async with async_session() as session:
        phase = (
            await session.execute(
                select(ScanPhase)
                .where(ScanPhase.scan_run_id == scan_run_id)
                .where(ScanPhase.phase_name == phase_name)
            )
        ).scalar_one_or_none()
        if phase:
            phase.status = "complete"
            phase.completed_at = datetime.utcnow()
            phase.result_summary = summary or {}
        await session.commit()
    await publish(
        scan_run_id,
        {"type": "phase_done", "phase": phase_name, "summary": summary or {}},
    )


async def phase_failed(scan_run_id: int, phase_name: str, error: str) -> None:
    async with async_session() as session:
        phase = (
            await session.execute(
                select(ScanPhase)
                .where(ScanPhase.scan_run_id == scan_run_id)
                .where(ScanPhase.phase_name == phase_name)
            )
        ).scalar_one_or_none()
        if phase:
            phase.status = "failed"
            phase.completed_at = datetime.utcnow()
            phase.error_message = error[:2000]
        await session.commit()
    await publish(scan_run_id, {"type": "phase_failed", "phase": phase_name, "error": error})


async def progress(scan_run_id: int, message: str, **fields: object) -> None:
    await publish(scan_run_id, {"type": "progress", "message": message, **fields})


async def scan_done(scan_run_id: int, status: str) -> None:
    await publish(scan_run_id, {"type": "scan_done", "status": status})
