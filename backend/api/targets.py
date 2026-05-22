from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select

from db.models import Target
from db.session import async_session

router = APIRouter()


class TargetCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    root_domains: list[str] = Field(..., min_length=1)
    program_url: str = ""
    notes: str = ""
    scan_interval_hours: int = 24


class TargetUpdate(BaseModel):
    name: str | None = None
    notes: str | None = None
    status: str | None = None
    scan_interval_hours: int | None = None
    program_url: str | None = None


@router.get("/api/v1/targets")
async def list_targets():
    async with async_session() as session:
        return (
            await session.execute(
                select(Target)
                .where(Target.status != "archived")
                .order_by(Target.created_at.desc())
            )
        ).scalars().all()


@router.post("/api/v1/targets", status_code=201)
async def create_target(body: TargetCreate):
    domains = sorted({domain.lower().strip().rstrip(".") for domain in body.root_domains if domain.strip()})
    if not domains:
        raise HTTPException(400, "At least one root domain required")
    async with async_session() as session:
        target = Target(
            name=body.name,
            root_domains=domains,
            program_url=body.program_url,
            notes=body.notes,
            scan_interval_hours=body.scan_interval_hours,
        )
        session.add(target)
        await session.commit()
        await session.refresh(target)
        return target


@router.get("/api/v1/targets/{target_id}")
async def get_target(target_id: int):
    async with async_session() as session:
        target = await session.get(Target, target_id)
        if not target:
            raise HTTPException(404, "Target not found")
        return target


@router.patch("/api/v1/targets/{target_id}")
async def update_target(target_id: int, body: TargetUpdate):
    async with async_session() as session:
        target = await session.get(Target, target_id)
        if not target:
            raise HTTPException(404, "Target not found")
        for field, value in body.model_dump(exclude_none=True).items():
            setattr(target, field, value)
        await session.commit()
        await session.refresh(target)
        return target


@router.delete("/api/v1/targets/{target_id}", status_code=204)
async def archive_target(target_id: int):
    async with async_session() as session:
        target = await session.get(Target, target_id)
        if not target:
            raise HTTPException(404, "Target not found")
        target.status = "archived"
        await session.commit()
