from __future__ import annotations

from datetime import datetime
from typing import Annotated

import structlog
from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from db.models import Target
from db.session import async_session

log = structlog.get_logger()
router = APIRouter()


class TargetCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    root_domains: list[str] = Field(min_length=1)
    program_url: str = Field(default="", max_length=500)
    notes: str = ""
    scan_interval_hours: int = Field(default=24, ge=1, le=8760)

    @field_validator("name", "program_url", "notes")
    @classmethod
    def _strip_text(cls, value: str) -> str:
        return value.strip()

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        if not value:
            raise ValueError("target name is required")
        return value

    @field_validator("root_domains")
    @classmethod
    def _normalize_root_domains(cls, domains: list[str]) -> list[str]:
        normalized: list[str] = []
        seen: set[str] = set()
        for raw_domain in domains:
            domain = raw_domain.strip().lower().removeprefix("*.").rstrip(".")
            if not domain:
                continue
            if "/" in domain or "://" in domain or " " in domain:
                raise ValueError(f"invalid root domain: {raw_domain}")
            labels = domain.split(".")
            if len(labels) < 2 or any(not label for label in labels):
                raise ValueError(f"invalid root domain: {raw_domain}")
            if domain not in seen:
                normalized.append(domain)
                seen.add(domain)

        if not normalized:
            raise ValueError("at least one root domain is required")
        return normalized


class TargetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    updated_at: datetime
    name: str
    root_domains: list[str]
    program_url: str
    notes: str
    status: str
    scan_interval_hours: int
    last_scanned_at: datetime | None
    asset_count: int
    alive_count: int
    finding_count: int
    open_finding_count: int


@router.post(
    "/targets",
    response_model=TargetResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_target(body: TargetCreate) -> Target:
    log.info("target_create_requested", name=body.name, root_domains=body.root_domains)
    target = Target(
        name=body.name,
        root_domains=body.root_domains,
        program_url=body.program_url,
        notes=body.notes,
        scan_interval_hours=body.scan_interval_hours,
    )

    try:
        async with async_session() as session:
            session.add(target)
            await session.commit()
            await session.refresh(target)
    except SQLAlchemyError as exc:
        log.error(
            "target_create_failed",
            name=body.name,
            error=str(exc),
            error_type=type(exc).__name__,
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="failed to create target",
        ) from exc

    log.info("target_created", target_id=target.id, root_domains=target.root_domains)
    return target


@router.get("/targets", response_model=list[TargetResponse])
async def list_targets(
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[Target]:
    try:
        async with async_session() as session:
            targets = (
                await session.execute(
                    select(Target)
                    .order_by(Target.created_at.desc(), Target.id.desc())
                    .offset(offset)
                    .limit(limit)
                )
            ).scalars().all()
    except SQLAlchemyError as exc:
        log.error(
            "target_list_failed",
            error=str(exc),
            error_type=type(exc).__name__,
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="failed to list targets",
        ) from exc

    log.info("targets_listed", count=len(targets), limit=limit, offset=offset)
    return list(targets)


@router.get("/targets/{target_id}", response_model=TargetResponse)
async def get_target(target_id: int) -> Target:
    if target_id < 1:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="target id must be positive",
        )

    try:
        async with async_session() as session:
            target = await session.get(Target, target_id)
    except SQLAlchemyError as exc:
        log.error(
            "target_get_failed",
            target_id=target_id,
            error=str(exc),
            error_type=type(exc).__name__,
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="failed to get target",
        ) from exc

    if target is None:
        log.info("target_not_found", target_id=target_id)
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="target not found",
        )

    log.info("target_retrieved", target_id=target_id)
    return target
