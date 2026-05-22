import structlog
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api import assets, changes, findings, health, report, scans, sse, targets
from config import settings
from db.models import Base
from db.session import engine

log = structlog.get_logger()

app = FastAPI(title="ReconAI", version="3.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
async def startup() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    log.info("api_started")


app.include_router(health.router)
app.include_router(targets.router)
app.include_router(scans.router)
app.include_router(assets.router)
app.include_router(findings.router)
app.include_router(changes.router)
app.include_router(report.router)
app.include_router(sse.router)
