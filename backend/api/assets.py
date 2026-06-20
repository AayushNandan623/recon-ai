from __future__ import annotations

from datetime import datetime
from typing import Annotated

import structlog
from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from db.models import Asset
from db.session import async_session

log = structlog.get_logger()
router = APIRouter()


class AssetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    target_id: int
    first_seen: datetime
    last_seen: datetime
    last_scan_id: int | None
    asset_type: str
    value: str
    is_alive: bool
    is_new: bool
    a_records: list[str]
    aaaa_records: list[str]
    cname: str
    cname_chain: list[str]
    mx_records: list[str]
    ns_records: list[str]
    txt_records: list[str]
    dns_resolves: bool
    asn: str
    asn_org: str
    cloud_provider: str
    cdn: str
    http_status: int | None
    https_status: int | None
    http_title: str
    https_title: str
    http_server: str
    technologies: list[str]
    redirect_chain: list[str]
    response_hash: str
    has_login_panel: bool
    has_admin_panel: bool
    is_takeover_candidate: bool
    takeover_service: str
    takeover_confidence: str
    takeover_evidence: str
    takeover_status: str
    tags: list[str]
    interest_score: int
    ai_priority_score: int | None
    ai_explanation: str | None
    sources: list[str]
    source_count: int


def _clean_optional_filter(value: str | None, field_name: str) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"{field_name} filter cannot be blank",
        )
    return cleaned


@router.get("/assets", response_model=list[AssetResponse])
async def list_assets(
    target_id: Annotated[int | None, Query(ge=1)] = None,
    alive: bool | None = None,
    tags: Annotated[str | None, Query(min_length=1)] = None,
    is_new: bool | None = None,
    min_score: Annotated[int | None, Query(ge=0, le=100)] = None,
    source: Annotated[str | None, Query(min_length=1, max_length=100)] = None,
    hostname: Annotated[str | None, Query(min_length=1, max_length=500)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[Asset]:
    source_filter = _clean_optional_filter(source, "source")
    hostname_filter = _clean_optional_filter(hostname, "hostname")
    tag_filters = [tag.strip() for tag in (tags or "").split(",") if tag.strip()]

    try:
        async with async_session() as session:
            statement = select(Asset).order_by(
                Asset.last_seen.desc(),
                Asset.id.desc(),
            )
            if target_id is not None:
                statement = statement.where(Asset.target_id == target_id)
            if alive is not None:
                statement = statement.where(Asset.is_alive.is_(alive))
            if tag_filters:
                statement = statement.where(Asset.tags.contains(tag_filters))
            if is_new is not None:
                statement = statement.where(Asset.is_new.is_(is_new))
            if min_score is not None:
                statement = statement.where(Asset.interest_score >= min_score)
            if source_filter is not None:
                statement = statement.where(Asset.sources.contains([source_filter]))
            if hostname_filter is not None:
                statement = statement.where(Asset.value.ilike(f"%{hostname_filter}%"))

            assets = (
                (await session.execute(statement.offset(offset).limit(limit)))
                .scalars()
                .all()
            )
    except HTTPException:
        raise
    except SQLAlchemyError as exc:
        log.error(
            "asset_list_failed",
            target_id=target_id,
            source=source_filter,
            hostname=hostname_filter,
            error=str(exc),
            error_type=type(exc).__name__,
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="failed to list assets",
        ) from exc

    log.info(
        "assets_listed",
        count=len(assets),
        target_id=target_id,
        source=source_filter,
        hostname=hostname_filter,
        limit=limit,
        offset=offset,
    )
    return list(assets)


@router.get("/assets/{asset_id}", response_model=AssetResponse)
async def get_asset(asset_id: int) -> Asset:
    if asset_id < 1:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="asset id must be positive",
        )

    try:
        async with async_session() as session:
            asset = await session.get(Asset, asset_id)
    except SQLAlchemyError as exc:
        log.error(
            "asset_get_failed",
            asset_id=asset_id,
            error=str(exc),
            error_type=type(exc).__name__,
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="failed to get asset",
        ) from exc

    if asset is None:
        log.info("asset_not_found", asset_id=asset_id)
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="asset not found",
        )

    log.info("asset_retrieved", asset_id=asset_id, target_id=asset.target_id)
    return asset
