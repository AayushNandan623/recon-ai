from datetime import datetime

import structlog
from arq import cron as arq_cron
from arq.connections import RedisSettings
from sqlalchemy import or_, select, text

from config import settings
from db.models import ScanPhase, ScanRun, Target
from db.session import async_session
from recon.capabilities import build_registry
from recon.orchestrator import run_scan
from recon.sources.subfinder import write_provider_config

log = structlog.get_logger()

PHASE_NAMES = ["subdomain", "dns", "http", "takeover", "tagging", "scoring", "ai"]


async def startup(ctx) -> None:
    write_provider_config()
    await build_registry()


async def scheduled_rescan(ctx) -> None:
    now = datetime.utcnow()
    async with async_session() as session:
        targets = (
            await session.execute(
                select(Target)
                .where(Target.status == "active")
                .where(
                    or_(
                        Target.last_scanned_at == None,
                        text(
                            "last_scanned_at + (scan_interval_hours * interval '1 hour') < NOW()"
                        ),
                    )
                )
            )
        ).scalars().all()
        for target in targets:
            running = (
                await session.execute(
                    select(ScanRun)
                    .where(ScanRun.target_id == target.id)
                    .where(ScanRun.status.in_(["queued", "running"]))
                )
            ).scalar_one_or_none()
            if running:
                continue
            scan = ScanRun(
                target_id=target.id,
                triggered_by="scheduled",
                status="queued",
                current_phase="subdomain",
                created_at=now,
            )
            session.add(scan)
            await session.flush()
            for phase_name in PHASE_NAMES:
                session.add(ScanPhase(scan_run_id=scan.id, phase_name=phase_name))
            await session.commit()
            await ctx["redis"].enqueue_job("run_scan", scan.id)


class WorkerSettings:
    functions = [run_scan]
    on_startup = startup
    redis_settings = RedisSettings.from_dsn(settings.redis_url)
    job_timeout = 86400
    cron_jobs = [arq_cron(scheduled_rescan, minute=0)]
