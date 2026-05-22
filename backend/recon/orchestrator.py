import os
from datetime import datetime
from typing import Awaitable, Callable

import structlog
from sqlalchemy import case, func, select

from config import settings
from db.models import Asset, Finding, ScanRun, Target
from db.session import async_session
from recon.phases.ai import run_ai_phase
from recon.phases.dns import run_dns_phase
from recon.phases.http import run_http_phase
from recon.phases.scoring import run_scoring_phase
from recon.phases.subdomain import run_subdomain_phase
from recon.phases.tagging import run_tagging_phase
from recon.phases.takeover import run_takeover_phase
from recon.progress import phase_failed, scan_done

log = structlog.get_logger()

PhaseFn = Callable[..., Awaitable[dict]]


async def _update_target_counters(target_id: int) -> None:
    async with async_session() as session:
        asset_counts = (
            await session.execute(
                select(
                    func.count(Asset.id).label("total"),
                    func.sum(case((Asset.is_alive == True, 1), else_=0)).label("alive"),
                ).where(Asset.target_id == target_id)
            )
        ).one()
        finding_counts = (
            await session.execute(
                select(
                    func.count(Finding.id).label("total"),
                    func.sum(case((Finding.status == "open", 1), else_=0)).label("open"),
                ).where(Finding.target_id == target_id)
            )
        ).one()
        target = await session.get(Target, target_id)
        if target:
            target.asset_count = asset_counts.total or 0
            target.alive_count = asset_counts.alive or 0
            target.finding_count = finding_counts.total or 0
            target.open_finding_count = finding_counts.open or 0
            target.last_scanned_at = datetime.utcnow()
        await session.commit()


async def _finalize_scan(scan_run_id: int, target_id: int, had_failures: bool) -> None:
    await _update_target_counters(target_id)
    async with async_session() as session:
        scan = await session.get(ScanRun, scan_run_id)
        if scan:
            scan.status = "partial_success" if had_failures else "complete"
            scan.completed_at = datetime.utcnow()
            asset_counts = (
                await session.execute(
                    select(
                        func.count(Asset.id),
                        func.sum(case((Asset.is_new == True, 1), else_=0)),
                    )
                    .where(Asset.target_id == target_id)
                )
            ).one()
            finding_count = (
                await session.execute(
                    select(func.count(Finding.id)).where(Finding.target_id == target_id)
                )
            ).scalar_one()
            scan.subdomains_found = asset_counts[0] or 0
            scan.assets_new = asset_counts[1] or 0
            scan.findings_created = finding_count or 0
        await session.commit()
    await scan_done(scan_run_id, "partial_success" if had_failures else "complete")


async def run_scan(ctx, scan_run_id: int) -> None:
    async with async_session() as session:
        scan = await session.get(ScanRun, scan_run_id)
        if not scan:
            return
        target = await session.get(Target, scan.target_id)
        if not target:
            scan.status = "failed"
            scan.error_message = "Target not found"
            await session.commit()
            return
        target_id = target.id
        root_domains = target.root_domains

    artifacts_dir = os.path.join(settings.artifacts_path, str(target_id), str(scan_run_id))
    os.makedirs(artifacts_dir, exist_ok=True)
    had_failures = False

    phases: list[tuple[str, PhaseFn, tuple]] = [
        ("subdomain", run_subdomain_phase, (target_id, scan_run_id, root_domains, artifacts_dir)),
        ("dns", run_dns_phase, (target_id, scan_run_id, artifacts_dir)),
        ("http", run_http_phase, (target_id, scan_run_id, artifacts_dir)),
        ("takeover", run_takeover_phase, (target_id, scan_run_id, artifacts_dir)),
        ("tagging", run_tagging_phase, (target_id, scan_run_id, artifacts_dir)),
        ("scoring", run_scoring_phase, (target_id, scan_run_id, artifacts_dir)),
        ("ai", run_ai_phase, (target_id, scan_run_id, artifacts_dir)),
    ]
    for phase_name, fn, args in phases:
        try:
            await fn(*args)
        except Exception as exc:
            had_failures = True
            log.error(
                "phase_failed",
                phase=phase_name,
                scan_run_id=scan_run_id,
                error=str(exc),
                error_type=type(exc).__name__,
            )
            await phase_failed(scan_run_id, phase_name, str(exc))

    await _finalize_scan(scan_run_id, target_id, had_failures)
