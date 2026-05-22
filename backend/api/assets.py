from fastapi import APIRouter, HTTPException, Query
from sqlalchemy import and_, func, select

from db.models import Asset
from db.session import async_session

router = APIRouter()


@router.get("/api/v1/targets/{target_id}/assets")
async def list_assets(
    target_id: int,
    alive: bool | None = Query(None),
    tags: str | None = Query(None),
    cloud: str | None = Query(None),
    is_new: bool | None = Query(None),
    min_score: int | None = Query(None),
    source: str | None = Query(None),
    search: str | None = Query(None),
    takeover: bool | None = Query(None),
    sort: str = Query("interest_score"),
    order: str = Query("desc"),
    limit: int = Query(100, le=500),
    offset: int = Query(0),
):
    filters = [Asset.target_id == target_id]
    if alive is not None:
        filters.append(Asset.is_alive == alive)
    if is_new is not None:
        filters.append(Asset.is_new == is_new)
    if takeover is not None:
        filters.append(Asset.is_takeover_candidate == takeover)
    if cloud:
        filters.append(Asset.cloud_provider == cloud)
    if min_score is not None:
        filters.append(Asset.interest_score >= min_score)
    if search:
        filters.append(Asset.value.ilike(f"%{search}%"))
    if tags:
        for tag in tags.split(","):
            if tag.strip():
                filters.append(Asset.tags.contains([tag.strip()]))
    if source:
        filters.append(Asset.sources.contains([source]))
    sort_col = {
        "interest_score": Asset.interest_score,
        "first_seen": Asset.first_seen,
        "last_seen": Asset.last_seen,
        "value": Asset.value,
    }.get(sort, Asset.interest_score)
    order_fn = sort_col.desc() if order == "desc" else sort_col.asc()
    async with async_session() as session:
        total = (
            await session.execute(select(func.count(Asset.id)).where(and_(*filters)))
        ).scalar_one()
        rows = (
            await session.execute(
                select(Asset).where(and_(*filters)).order_by(order_fn).limit(limit).offset(offset)
            )
        ).scalars().all()
    return {"total": total, "limit": limit, "offset": offset, "items": rows}


@router.get("/api/v1/assets/{asset_id}")
async def get_asset(asset_id: int):
    async with async_session() as session:
        asset = await session.get(Asset, asset_id)
        if not asset:
            raise HTTPException(404, "Asset not found")
        return asset


@router.patch("/api/v1/assets/{asset_id}")
async def update_asset(asset_id: int, body: dict):
    allowed = {"takeover_status", "notes"}
    update_data = {key: value for key, value in body.items() if key in allowed}
    if not update_data:
        raise HTTPException(400, "No valid fields to update")
    async with async_session() as session:
        asset = await session.get(Asset, asset_id)
        if not asset:
            raise HTTPException(404, "Asset not found")
        for key, value in update_data.items():
            setattr(asset, key, value)
        await session.commit()
        await session.refresh(asset)
        return asset
