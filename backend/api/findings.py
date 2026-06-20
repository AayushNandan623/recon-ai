from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

import structlog
from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from db.models import Finding
from db.session import async_session

log = structlog.get_logger()
router = APIRouter()

ALLOWED_SEVERITIES = {"info", "low", "medium", "high", "critical"}
ALLOWED_STATUSES = {"open", "investigating", "false_positive", "resolved", "reported"}


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    target_id: int
    asset_id: int
    scan_run_id: int
    created_at: datetime
    updated_at: datetime
    finding_type: str
    title: str
    description: str
    severity: str
    confidence: str
    asset_value: str
    evidence: dict[str, Any] | None
    reproduction_steps: list[str]
    ai_explanation: str | None
    ai_priority_score: int | None
    ai_bounty_likelihood: str | None
    ai_suggested_action: str | None
    status: str
    notes: str
    is_new: bool


class FindingUpdate(BaseModel):
    status: str | None = None
    notes: str | None = None

    @classmethod
    def _normalize_status(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in ALLOWED_STATUSES:
            raise ValueError(
                f"status must be one of: {', '.join(sorted(ALLOWED_STATUSES))}"
            )
        return normalized

    def normalized_changes(self) -> dict[str, str]:
        changes = self.model_dump(exclude_unset=True)
        if "status" in changes and changes["status"] is not None:
            changes["status"] = self._normalize_status(changes["status"])
        if "notes" in changes and changes["notes"] is not None:
            changes["notes"] = changes["notes"].strip()
        return changes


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


def _validate_severity(severity: str | None) -> str | None:
    cleaned = _clean_optional_filter(severity, "severity")
    if cleaned is None:
        return None

    normalized = cleaned.lower()
    if normalized not in ALLOWED_SEVERITIES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"severity must be one of: {', '.join(sorted(ALLOWED_SEVERITIES))}",
        )
    return normalized


@router.get("/findings", response_model=list[FindingResponse])
async def list_findings(
    severity: Annotated[str | None, Query(min_length=1, max_length=20)] = None,
    finding_type: Annotated[str | None, Query(min_length=1, max_length=50)] = None,
    target_id: Annotated[int | None, Query(ge=1)] = None,
    finding_status: Annotated[
        str | None, Query(alias="status", min_length=1, max_length=20)
    ] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[Finding]:
    severity_filter = _validate_severity(severity)
    finding_type_filter = _clean_optional_filter(finding_type, "finding_type")
    status_filter = _clean_optional_filter(finding_status, "status")
    if status_filter is not None:
        status_filter = status_filter.lower()
        if status_filter not in ALLOWED_STATUSES:
            raise HTTPException(
                status_code=422,
                detail=f"status must be one of: {', '.join(sorted(ALLOWED_STATUSES))}",
            )

    try:
        async with async_session() as session:
            statement = select(Finding).order_by(
                Finding.created_at.desc(),
                Finding.id.desc(),
            )
            if severity_filter is not None:
                statement = statement.where(Finding.severity == severity_filter)
            if finding_type_filter is not None:
                statement = statement.where(Finding.finding_type == finding_type_filter)
            if target_id is not None:
                statement = statement.where(Finding.target_id == target_id)
            if status_filter is not None:
                statement = statement.where(Finding.status == status_filter)

            findings = (
                (await session.execute(statement.offset(offset).limit(limit)))
                .scalars()
                .all()
            )
    except HTTPException:
        raise
    except SQLAlchemyError as exc:
        log.error(
            "finding_list_failed",
            severity=severity_filter,
            finding_type=finding_type_filter,
            target_id=target_id,
            error=str(exc),
            error_type=type(exc).__name__,
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="failed to list findings",
        ) from exc

    log.info(
        "findings_listed",
        count=len(findings),
        severity=severity_filter,
        finding_type=finding_type_filter,
        target_id=target_id,
        limit=limit,
        offset=offset,
    )
    return list(findings)


@router.get("/findings/{finding_id}", response_model=FindingResponse)
async def get_finding(finding_id: int) -> Finding:
    if finding_id < 1:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="finding id must be positive",
        )

    try:
        async with async_session() as session:
            finding = await session.get(Finding, finding_id)
    except SQLAlchemyError as exc:
        log.error(
            "finding_get_failed",
            finding_id=finding_id,
            error=str(exc),
            error_type=type(exc).__name__,
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="failed to get finding",
        ) from exc

    if finding is None:
        log.info("finding_not_found", finding_id=finding_id)
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="finding not found",
        )

    log.info(
        "finding_retrieved",
        finding_id=finding_id,
        target_id=finding.target_id,
        asset_id=finding.asset_id,
    )
    return finding


@router.patch("/findings/{finding_id}", response_model=FindingResponse)
async def update_finding(finding_id: int, body: FindingUpdate) -> Finding:
    try:
        changes = body.normalized_changes()
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    try:
        async with async_session() as session:
            finding = await session.get(Finding, finding_id)
            if finding is None:
                raise HTTPException(status_code=404, detail="finding not found")
            for field_name, value in changes.items():
                setattr(finding, field_name, value)
            await session.commit()
            await session.refresh(finding)
            return finding
    except HTTPException:
        raise
    except SQLAlchemyError as exc:
        raise HTTPException(status_code=500, detail="failed to update finding") from exc
