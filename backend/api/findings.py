from fastapi import APIRouter, HTTPException, Query
from sqlalchemy import and_, func, select

from db.models import Finding
from db.session import async_session

router = APIRouter()
SEVERITY_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


@router.get("/api/v1/targets/{target_id}/findings")
async def list_findings(
    target_id: int,
    status: str | None = Query(None),
    finding_type: str | None = Query(None),
    severity: str | None = Query(None),
    is_new: bool | None = Query(None),
    sort: str = Query("ai_priority_score"),
    limit: int = Query(100, le=500),
    offset: int = Query(0),
):
    filters = [Finding.target_id == target_id]
    if status:
        filters.append(Finding.status.in_([item.strip() for item in status.split(",")]))
    if finding_type:
        filters.append(Finding.finding_type == finding_type)
    if severity:
        filters.append(Finding.severity.in_([item.strip() for item in severity.split(",")]))
    if is_new is not None:
        filters.append(Finding.is_new == is_new)
    sort_col = {
        "ai_priority_score": Finding.ai_priority_score.desc().nulls_last(),
        "created_at": Finding.created_at.desc(),
        "severity": Finding.severity.desc(),
    }.get(sort, Finding.ai_priority_score.desc().nulls_last())
    async with async_session() as session:
        total = (
            await session.execute(select(func.count(Finding.id)).where(and_(*filters)))
        ).scalar_one()
        rows = (
            await session.execute(
                select(Finding)
                .where(and_(*filters))
                .order_by(sort_col)
                .limit(limit)
                .offset(offset)
            )
        ).scalars().all()
    if sort == "severity":
        rows = sorted(rows, key=lambda finding: SEVERITY_ORDER.get(finding.severity, 0), reverse=True)
    return {"total": total, "items": rows}


@router.get("/api/v1/findings/{finding_id}")
async def get_finding(finding_id: int):
    async with async_session() as session:
        finding = await session.get(Finding, finding_id)
        if not finding:
            raise HTTPException(404, "Finding not found")
        if finding.is_new:
            finding.is_new = False
            await session.commit()
        return finding


@router.patch("/api/v1/findings/{finding_id}")
async def update_finding(finding_id: int, body: dict):
    allowed = {"status", "notes"}
    update_data = {key: value for key, value in body.items() if key in allowed}
    valid_statuses = {"open", "investigating", "false_positive", "resolved", "reported"}
    if not update_data:
        raise HTTPException(400, "No valid fields to update")
    if "status" in update_data and update_data["status"] not in valid_statuses:
        raise HTTPException(400, f"Invalid status. Must be one of: {valid_statuses}")
    async with async_session() as session:
        finding = await session.get(Finding, finding_id)
        if not finding:
            raise HTTPException(404, "Finding not found")
        for key, value in update_data.items():
            setattr(finding, key, value)
        await session.commit()
        await session.refresh(finding)
        return finding
