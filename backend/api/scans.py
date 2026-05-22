from arq import create_pool
from arq.connections import RedisSettings
from fastapi import APIRouter, HTTPException
from sqlalchemy import select

from config import settings
from db.models import ScanPhase, ScanRun, Target
from db.session import async_session

router = APIRouter()

PHASE_NAMES = ["subdomain", "dns", "http", "takeover", "tagging", "scoring", "ai"]


@router.post("/api/v1/targets/{target_id}/scan")
async def trigger_scan(target_id: int, triggered_by: str = "manual"):
    async with async_session() as session:
        target = await session.get(Target, target_id)
        if not target:
            raise HTTPException(404, "Target not found")
        if target.status != "active":
            raise HTTPException(400, f"Target status is {target.status}")
        running = (
            await session.execute(
                select(ScanRun)
                .where(ScanRun.target_id == target_id)
                .where(ScanRun.status.in_(["queued", "running"]))
            )
        ).scalar_one_or_none()
        if running:
            raise HTTPException(409, f"Scan {running.id} already in progress")
        scan_run = ScanRun(
            target_id=target_id,
            triggered_by=triggered_by,
            status="queued",
            current_phase="subdomain",
        )
        session.add(scan_run)
        await session.flush()
        for phase_name in PHASE_NAMES:
            session.add(ScanPhase(scan_run_id=scan_run.id, phase_name=phase_name))
        await session.commit()
        scan_run_id = scan_run.id

    redis = await create_pool(RedisSettings.from_dsn(settings.redis_url))
    await redis.enqueue_job("run_scan", scan_run_id)
    await redis.aclose()
    return {"scan_run_id": scan_run_id, "status": "queued"}


@router.get("/api/v1/targets/{target_id}/scans")
async def list_scans(target_id: int, limit: int = 50):
    async with async_session() as session:
        return (
            await session.execute(
                select(ScanRun)
                .where(ScanRun.target_id == target_id)
                .order_by(ScanRun.created_at.desc())
                .limit(limit)
            )
        ).scalars().all()


@router.get("/api/v1/scans/{scan_run_id}")
async def get_scan(scan_run_id: int):
    async with async_session() as session:
        scan = await session.get(ScanRun, scan_run_id)
        if not scan:
            raise HTTPException(404, "Scan not found")
        phases = (
            await session.execute(
                select(ScanPhase)
                .where(ScanPhase.scan_run_id == scan_run_id)
                .order_by(ScanPhase.id)
            )
        ).scalars().all()
    return {"scan": scan, "phases": phases}


@router.delete("/api/v1/scans/{scan_run_id}")
async def cancel_scan(scan_run_id: int):
    async with async_session() as session:
        scan = await session.get(ScanRun, scan_run_id)
        if not scan:
            raise HTTPException(404, "Scan not found")
        if scan.status not in {"queued", "running"}:
            return {"status": scan.status}
        scan.status = "cancelled"
        await session.commit()
    return {"status": "cancelled"}
