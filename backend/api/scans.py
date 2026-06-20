from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any

import structlog
from fastapi import APIRouter, HTTPException, Query, Response, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from config import settings
from db.models import ScanPhase, ScanRun, Target
from db.session import async_session
from recon.orchestrator import PHASE_NAMES
from worker import run_scan as worker_run_scan

log = structlog.get_logger()
router = APIRouter()


class ScanCreate(BaseModel):
    triggered_by: str = Field(default="manual", min_length=1, max_length=40)

    @field_validator("triggered_by")
    @classmethod
    def _normalize_triggered_by(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("triggered_by is required")
        return normalized


class ScanPhaseResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_run_id: int
    phase_name: str
    status: str
    started_at: datetime | None
    completed_at: datetime | None
    items_processed: int
    items_total: int
    error_message: str | None
    result_summary: dict[str, Any] | None


class ScanResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    target_id: int
    created_at: datetime
    completed_at: datetime | None
    triggered_by: str
    status: str
    current_phase: str
    error_message: str | None
    subdomains_found: int
    assets_new: int
    assets_changed: int
    assets_gone: int
    findings_created: int
    ai_summary: str | None


class ScanDetailResponse(ScanResponse):
    phases: list[ScanPhaseResponse]


async def _enqueue_scan(scan_run_id: int) -> None:
    try:
        from arq import create_pool
        from arq.connections import RedisSettings
    except ImportError as exc:  # pragma: no cover - depends on runtime image
        raise RuntimeError("ARQ is not installed") from exc

    redis = await create_pool(RedisSettings.from_dsn(settings.redis_url))
    try:
        await redis.enqueue_job(
            worker_run_scan.__name__,
            scan_run_id,
            _job_id=f"scan:{scan_run_id}",
        )
    finally:
        close = getattr(redis, "aclose", None) or getattr(redis, "close", None)
        if close is not None:
            result = close()
            if hasattr(result, "__await__"):
                await result


async def _abort_scan_job(scan_run_id: int) -> bool:
    try:
        from arq import create_pool
        from arq.connections import RedisSettings
        from arq.jobs import Job
    except ImportError as exc:  # pragma: no cover - depends on runtime image
        raise RuntimeError("ARQ is not installed") from exc

    redis = await create_pool(RedisSettings.from_dsn(settings.redis_url))
    try:
        return await Job(f"scan:{scan_run_id}", redis).abort(timeout=5)
    finally:
        close = getattr(redis, "aclose", None) or getattr(redis, "close", None)
        if close is not None:
            result = close()
            if hasattr(result, "__await__"):
                await result


async def _mark_scan_enqueue_failed(scan_run_id: int, error: str) -> None:
    try:
        async with async_session() as session:
            scan_run = await session.get(ScanRun, scan_run_id)
            if scan_run is not None:
                scan_run.status = "failed"
                scan_run.error_message = error
                await session.commit()
    except SQLAlchemyError as exc:
        log.error(
            "scan_enqueue_failure_status_update_failed",
            scan_run_id=scan_run_id,
            error=str(exc),
            error_type=type(exc).__name__,
            exc_info=True,
        )


@router.post(
    "/targets/{target_id}/scan",
    response_model=ScanDetailResponse,
    status_code=status.HTTP_201_CREATED,
)
async def start_scan(
    target_id: int, body: ScanCreate | None = None
) -> ScanDetailResponse:
    if target_id < 1:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="target id must be positive",
        )

    payload = body or ScanCreate()
    log.info(
        "scan_start_requested",
        target_id=target_id,
        triggered_by=payload.triggered_by,
    )

    try:
        async with async_session() as session:
            target = await session.get(Target, target_id)
            if target is None:
                log.info("scan_start_target_not_found", target_id=target_id)
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="target not found",
                )
            if target.status != "active":
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"target status is {target.status}",
                )

            existing_scan = (
                await session.execute(
                    select(ScanRun)
                    .where(ScanRun.target_id == target_id)
                    .where(ScanRun.status.in_(("queued", "running")))
                    .order_by(ScanRun.created_at.desc())
                    .limit(1)
                )
            ).scalar_one_or_none()
            if existing_scan is not None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"scan {existing_scan.id} already in progress",
                )

            scan_run = ScanRun(
                target_id=target_id,
                triggered_by=payload.triggered_by,
                status="queued",
                current_phase=PHASE_NAMES[0],
            )
            session.add(scan_run)
            await session.flush()

            phases = [
                ScanPhase(
                    scan_run_id=scan_run.id,
                    phase_name=phase_name,
                    status="pending",
                )
                for phase_name in PHASE_NAMES
            ]
            session.add_all(phases)
            await session.commit()
            await session.refresh(scan_run)
    except HTTPException:
        raise
    except SQLAlchemyError as exc:
        log.error(
            "scan_start_failed",
            target_id=target_id,
            error=str(exc),
            error_type=type(exc).__name__,
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="failed to create scan",
        ) from exc

    try:
        await _enqueue_scan(scan_run.id)
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
        await _mark_scan_enqueue_failed(scan_run.id, error)
        log.error(
            "scan_enqueue_failed",
            scan_run_id=scan_run.id,
            target_id=target_id,
            error=error,
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="scan created but worker enqueue failed",
        ) from exc

    log.info("scan_queued", scan_run_id=scan_run.id, target_id=target_id)
    return ScanDetailResponse.model_validate({**scan_run.__dict__, "phases": phases})


@router.get("/scans", response_model=list[ScanResponse])
async def list_scans(
    target_id: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[ScanRun]:
    try:
        async with async_session() as session:
            statement = select(ScanRun).order_by(
                ScanRun.created_at.desc(),
                ScanRun.id.desc(),
            )
            if target_id is not None:
                statement = statement.where(ScanRun.target_id == target_id)
            scans = (
                (await session.execute(statement.offset(offset).limit(limit)))
                .scalars()
                .all()
            )
    except SQLAlchemyError as exc:
        log.error(
            "scan_list_failed",
            target_id=target_id,
            error=str(exc),
            error_type=type(exc).__name__,
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="failed to list scans",
        ) from exc

    log.info(
        "scans_listed",
        count=len(scans),
        target_id=target_id,
        limit=limit,
        offset=offset,
    )
    return list(scans)


@router.get("/scans/{scan_run_id}", response_model=ScanDetailResponse)
async def get_scan(scan_run_id: int) -> ScanDetailResponse:
    if scan_run_id < 1:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="scan id must be positive",
        )

    try:
        async with async_session() as session:
            scan_run = await session.get(ScanRun, scan_run_id)
            if scan_run is None:
                log.info("scan_not_found", scan_run_id=scan_run_id)
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="scan not found",
                )
            phases = (
                (
                    await session.execute(
                        select(ScanPhase)
                        .where(ScanPhase.scan_run_id == scan_run_id)
                        .order_by(ScanPhase.id.asc())
                    )
                )
                .scalars()
                .all()
            )
    except HTTPException:
        raise
    except SQLAlchemyError as exc:
        log.error(
            "scan_get_failed",
            scan_run_id=scan_run_id,
            error=str(exc),
            error_type=type(exc).__name__,
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="failed to get scan",
        ) from exc

    log.info("scan_retrieved", scan_run_id=scan_run_id, phase_count=len(phases))
    return ScanDetailResponse.model_validate({**scan_run.__dict__, "phases": phases})


@router.delete("/scans/{scan_run_id}", status_code=status.HTTP_204_NO_CONTENT)
async def cancel_scan(scan_run_id: int) -> Response:
    async with async_session() as session:
        scan_run = await session.get(ScanRun, scan_run_id)
        if scan_run is None:
            raise HTTPException(status_code=404, detail="scan not found")
        if scan_run.status not in {"queued", "running"}:
            raise HTTPException(
                status_code=409,
                detail=f"scan is already {scan_run.status}",
            )

    try:
        aborted = await _abort_scan_job(scan_run_id)
    except Exception as exc:
        log.error("scan_cancel_failed", scan_run_id=scan_run_id, exc_info=True)
        raise HTTPException(
            status_code=503, detail="failed to contact scan worker"
        ) from exc
    if not aborted:
        raise HTTPException(status_code=409, detail="scan job could not be aborted")

    completed_at = datetime.now(UTC)
    try:
        async with async_session() as session:
            scan_run = await session.get(ScanRun, scan_run_id)
            if scan_run is not None:
                scan_run.status = "cancelled"
                scan_run.current_phase = "cancelled"
                scan_run.completed_at = completed_at
                scan_run.error_message = "cancelled by user"
            phases = (
                (
                    await session.execute(
                        select(ScanPhase)
                        .where(ScanPhase.scan_run_id == scan_run_id)
                        .where(ScanPhase.status.in_(("pending", "running")))
                    )
                )
                .scalars()
                .all()
            )
            for phase in phases:
                phase.status = "skipped"
                phase.completed_at = completed_at
                phase.error_message = "scan cancelled"
            await session.commit()
    except SQLAlchemyError as exc:
        raise HTTPException(
            status_code=500,
            detail="worker stopped but cancellation status could not be persisted",
        ) from exc
    return Response(status_code=status.HTTP_204_NO_CONTENT)
