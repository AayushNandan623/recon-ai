from fastapi import APIRouter, Query
from sqlalchemy import and_, select

from db.models import Finding
from db.session import async_session

router = APIRouter()

CHANGE_FINDING_TYPES = {
    "became_takeover_candidate",
    "cname_changed",
    "cloud_provider_changed",
    "alive_status_changed",
    "content_changed",
}


@router.get("/api/v1/targets/{target_id}/changes")
async def list_changes(
    target_id: int,
    scan_run_id: int | None = Query(None),
    limit: int = Query(50, le=200),
    offset: int = Query(0),
):
    filters = [
        Finding.target_id == target_id,
        Finding.finding_type.in_(CHANGE_FINDING_TYPES),
    ]
    if scan_run_id:
        filters.append(Finding.scan_run_id == scan_run_id)
    async with async_session() as session:
        rows = (
            await session.execute(
                select(Finding)
                .where(and_(*filters))
                .order_by(Finding.created_at.desc())
                .limit(limit)
                .offset(offset)
            )
        ).scalars().all()
    groups: dict[int, list[Finding]] = {}
    for finding in rows:
        groups.setdefault(finding.scan_run_id, []).append(finding)
    return {
        "groups": [
            {"scan_run_id": scan_id, "changes": findings}
            for scan_id, findings in groups.items()
        ]
    }
