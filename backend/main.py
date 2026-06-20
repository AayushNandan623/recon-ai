from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import structlog
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.assets import router as assets_router
from api.changes import router as changes_router
from api.findings import router as findings_router
from api.report import router as report_router
from api.scans import router as scans_router
from api.sse import router as sse_router
from api.targets import router as targets_router
from config import settings
from db.session import check_database, close_db, init_db
from recon.capabilities import build_registry, registry
from utils.logging import configure_logging


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    configure_logging(settings.log_level, settings.debug)
    log = structlog.get_logger()
    capabilities = build_registry(settings)
    db_reachable, db_reason = await check_database()
    schema_ready = False
    schema_reason = "database unavailable"
    if db_reachable:
        schema_ready, schema_reason = await init_db()

    required_missing = capabilities.required_missing()
    startup_status = {
        "status": "healthy"
        if db_reachable and schema_ready and not required_missing
        else "degraded",
        "database": {"available": db_reachable, "reason": db_reason},
        "schema": {"available": schema_ready, "reason": schema_reason},
        "required_missing": [capability.name for capability in required_missing],
    }
    app.state.startup_status = startup_status
    log.info("startup_validation_complete", **startup_status)
    try:
        yield
    finally:
        await close_db()
        log.info("shutdown_complete")


app = FastAPI(title=settings.app_name, version="3.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

API_PREFIX = "/api/v1"
app.include_router(targets_router, prefix=API_PREFIX)
app.include_router(scans_router, prefix=API_PREFIX)
app.include_router(assets_router, prefix=API_PREFIX)
app.include_router(changes_router, prefix=API_PREFIX)
app.include_router(findings_router, prefix=API_PREFIX)
app.include_router(report_router, prefix=API_PREFIX)
app.include_router(sse_router, prefix=API_PREFIX)


@app.get("/api/v1/health")
async def health() -> dict[str, Any]:
    startup_status = getattr(app.state, "startup_status", None)
    return {
        "status": startup_status["status"] if startup_status else "starting",
        "startup": startup_status or {},
        "capabilities": registry.summary(),
    }


@app.get("/")
async def root() -> dict[str, str]:
    return {"service": settings.app_name, "status": "ok"}
