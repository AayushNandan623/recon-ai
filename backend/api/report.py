import structlog
from fastapi import APIRouter, BackgroundTasks, HTTPException
from sqlalchemy import select

from db.models import Asset, Finding, ScanRun, Target
from db.session import async_session
from intelligence.ai import generate_full_report

router = APIRouter()
log = structlog.get_logger()


@router.post("/api/v1/targets/{target_id}/report")
async def generate_report(target_id: int, background_tasks: BackgroundTasks):
    async with async_session() as session:
        target = await session.get(Target, target_id)
        if not target:
            raise HTTPException(404, "Target not found")
    background_tasks.add_task(_generate_and_store, target_id)
    return {"status": "generating", "target_id": target_id}


@router.get("/api/v1/targets/{target_id}/report")
async def get_report(target_id: int):
    async with async_session() as session:
        scan_run = (
            await session.execute(
                select(ScanRun)
                .where(ScanRun.target_id == target_id)
                .where(ScanRun.status.in_(["complete", "partial_success"]))
                .order_by(ScanRun.completed_at.desc())
            )
        ).scalars().first()
        if not scan_run or not scan_run.ai_summary:
            raise HTTPException(404, "No report available. Run a scan first.")
        target = await session.get(Target, target_id)
    return {
        "target_name": target.name if target else str(target_id),
        "generated_at": scan_run.completed_at,
        "scan_run_id": scan_run.id,
        "content": scan_run.ai_summary,
    }


async def _generate_and_store(target_id: int) -> None:
    async with async_session() as session:
        target = await session.get(Target, target_id)
        scan_run = (
            await session.execute(
                select(ScanRun)
                .where(ScanRun.target_id == target_id)
                .where(ScanRun.status.in_(["complete", "partial_success"]))
                .order_by(ScanRun.completed_at.desc())
            )
        ).scalars().first()
        if not target or not scan_run:
            return
        findings = (
            await session.execute(
                select(Finding)
                .where(Finding.target_id == target_id)
                .where(Finding.status != "false_positive")
                .order_by(Finding.ai_priority_score.desc().nulls_last())
                .limit(100)
            )
        ).scalars().all()
        assets = (
            await session.execute(
                select(Asset)
                .where(Asset.target_id == target_id)
                .where(Asset.is_alive == True)
                .order_by(Asset.interest_score.desc())
                .limit(200)
            )
        ).scalars().all()
    try:
        report_md = await generate_full_report(target, findings, assets)
        async with async_session() as session:
            scan = await session.get(ScanRun, scan_run.id)
            if scan:
                scan.ai_summary = report_md
                await session.commit()
    except Exception as exc:
        log.error("report_generation_failed", target_id=target_id, error=str(exc))
