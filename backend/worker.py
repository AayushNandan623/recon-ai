from __future__ import annotations

from typing import Any

import structlog

from config import settings
from db.session import check_database, close_db, init_db
from recon.capabilities import build_registry, registry
from recon.orchestrator import run_scan as orchestrate_scan
from recon.sources.subfinder import write_provider_config
from utils.logging import configure_logging

try:
    from arq.connections import RedisSettings
except ImportError:  # pragma: no cover - worker runtime dependency
    RedisSettings = None  # type: ignore[assignment]

log = structlog.get_logger()

JOB_TIMEOUT_SECONDS = 24 * 60 * 60
MAX_CONCURRENT_SCANS = 3
HEALTH_CHECK_INTERVAL_SECONDS = 30
MAX_TRIES = 3


def _redis_settings() -> Any:
    if RedisSettings is None:
        return None
    return RedisSettings.from_dsn(settings.redis_url)


def _source_availability() -> dict[str, bool]:
    return {
        "crtsh": True,
        "subfinder": registry.available("binary.subfinder"),
        "assetfinder": registry.available("binary.assetfinder"),
    }


async def startup(ctx: dict[str, Any]) -> None:
    configure_logging(settings.log_level, settings.debug)
    log.info("worker_starting")

    build_registry(settings)
    provider_count = write_provider_config()
    db_reachable, db_reason = await check_database()
    schema_ready = False
    schema_reason = "database unavailable"
    if db_reachable:
        schema_ready, schema_reason = await init_db()

    ctx["startup_status"] = {
        "database": {"available": db_reachable, "reason": db_reason},
        "schema": {"available": schema_ready, "reason": schema_reason},
        "capabilities": registry.summary(),
    }

    sources = _source_availability()
    log.info(
        "worker_ready",
        database_available=db_reachable,
        schema_ready=schema_ready,
        provider_config_count=provider_count,
        sources=sources,
        unavailable_capabilities=[
            capability.name for capability in registry.all() if not capability.available
        ],
        required_missing=[
            capability.name for capability in registry.required_missing()
        ],
    )

    if not db_reachable or not schema_ready:
        log.warning(
            "worker_database_degraded",
            database_reason=db_reason,
            schema_reason=schema_reason,
        )


async def shutdown(ctx: dict[str, Any]) -> None:
    log.info("worker_stopping")
    await close_db()
    log.info("worker_stopped")


async def run_scan(
    ctx: dict[str, Any] | int,
    scan_run_id: int | None = None,
) -> dict[str, Any]:
    """
    ARQ job adapter.

    ARQ passes its worker context as the first argument. Direct calls may pass
    only the scan_run_id, which keeps local smoke tests convenient.
    """
    if scan_run_id is None:
        scan_run_id = int(ctx)
    return await orchestrate_scan(int(scan_run_id))


class WorkerSettings:
    functions = [run_scan]
    on_startup = startup
    on_shutdown = shutdown
    redis_settings = _redis_settings()
    job_timeout = getattr(settings, "worker_job_timeout", JOB_TIMEOUT_SECONDS)
    max_jobs = getattr(settings, "max_concurrent_scans", MAX_CONCURRENT_SCANS)
    health_check_interval = HEALTH_CHECK_INTERVAL_SECONDS
    retry_jobs = True
    max_tries = MAX_TRIES
