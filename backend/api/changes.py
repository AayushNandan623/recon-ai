from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from api.findings import FindingResponse
from db.models import Finding, Target
from db.session import async_session
from recon.change_detect import CHANGE_FINDING_META

router = APIRouter()


@router.get("/targets/{target_id}/changes", response_model=list[FindingResponse])
async def list_changes(
    target_id: int,
    since_scan_id: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[Finding]:
    try:
        async with async_session() as session:
            if await session.get(Target, target_id) is None:
                raise HTTPException(status_code=404, detail="target not found")
            statement = (
                select(Finding)
                .where(Finding.target_id == target_id)
                .where(Finding.finding_type.in_(tuple(CHANGE_FINDING_META)))
                .order_by(Finding.scan_run_id.desc(), Finding.id.desc())
            )
            if since_scan_id is not None:
                statement = statement.where(Finding.scan_run_id > since_scan_id)
            changes = (
                (await session.execute(statement.offset(offset).limit(limit)))
                .scalars()
                .all()
            )
            return list(changes)
    except HTTPException:
        raise
    except SQLAlchemyError as exc:
        raise HTTPException(status_code=500, detail="failed to list changes") from exc
