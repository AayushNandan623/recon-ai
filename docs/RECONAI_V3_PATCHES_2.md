# RECONAI — IMPLEMENTATION GAPS (PATCH SET 2)
# Fills what coding agents still need to implement correctly.
# Targets: db/models.py, api/assets.py, api/findings.py,
#          api/changes.py, api/report.py, scheduler, main.py

---

## GAP 1 — db/models.py (actual SQLAlchemy code)

Previous docs described fields. This is the actual implementation.

```python
# db/models.py — complete file

from __future__ import annotations
from datetime import datetime
from typing import Optional
from sqlalchemy import (
    BigInteger, Boolean, DateTime, Integer, String, Text,
    ForeignKey, UniqueConstraint, Index, func
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from db.session import Base


class Target(Base):
    __tablename__ = "targets"

    id:                   Mapped[int]            = mapped_column(Integer, primary_key=True)
    created_at:           Mapped[datetime]        = mapped_column(DateTime, default=datetime.utcnow)
    updated_at:           Mapped[datetime]        = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    name:                 Mapped[str]             = mapped_column(String(255), nullable=False)
    root_domains:         Mapped[list[str]]       = mapped_column(ARRAY(String), nullable=False)
    program_url:          Mapped[str]             = mapped_column(String(500), default="")
    notes:                Mapped[str]             = mapped_column(Text, default="")
    status:               Mapped[str]             = mapped_column(String(20), default="active")  # active|paused|archived
    scan_interval_hours:  Mapped[int]             = mapped_column(Integer, default=24)
    last_scanned_at:      Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    asset_count:          Mapped[int]             = mapped_column(Integer, default=0)
    alive_count:          Mapped[int]             = mapped_column(Integer, default=0)
    finding_count:        Mapped[int]             = mapped_column(Integer, default=0)
    open_finding_count:   Mapped[int]             = mapped_column(Integer, default=0)

    scan_runs: Mapped[list["ScanRun"]]   = relationship(back_populates="target", cascade="all, delete-orphan")
    assets:    Mapped[list["Asset"]]     = relationship(back_populates="target", cascade="all, delete-orphan")
    findings:  Mapped[list["Finding"]]   = relationship(back_populates="target", cascade="all, delete-orphan")


class ScanRun(Base):
    __tablename__ = "scan_runs"

    id:               Mapped[int]            = mapped_column(Integer, primary_key=True)
    target_id:        Mapped[int]            = mapped_column(Integer, ForeignKey("targets.id"), nullable=False)
    created_at:       Mapped[datetime]        = mapped_column(DateTime, default=datetime.utcnow)
    completed_at:     Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    triggered_by:     Mapped[str]            = mapped_column(String(20), default="manual")
    status:           Mapped[str]            = mapped_column(String(20), default="queued")
    current_phase:    Mapped[str]            = mapped_column(String(50), default="subdomain")
    error_message:    Mapped[Optional[str]]  = mapped_column(Text, nullable=True)
    subdomains_found: Mapped[int]            = mapped_column(Integer, default=0)
    assets_new:       Mapped[int]            = mapped_column(Integer, default=0)
    assets_changed:   Mapped[int]            = mapped_column(Integer, default=0)
    assets_gone:      Mapped[int]            = mapped_column(Integer, default=0)
    findings_created: Mapped[int]            = mapped_column(Integer, default=0)
    ai_summary:       Mapped[Optional[str]]  = mapped_column(Text, nullable=True)

    target: Mapped["Target"]        = relationship(back_populates="scan_runs")
    phases: Mapped[list["ScanPhase"]] = relationship(back_populates="scan_run", cascade="all, delete-orphan")

    __table_args__ = (
        Index("ix_scan_runs_target_status", "target_id", "status"),
    )


class ScanPhase(Base):
    __tablename__ = "scan_phases"

    id:               Mapped[int]            = mapped_column(Integer, primary_key=True)
    scan_run_id:      Mapped[int]            = mapped_column(Integer, ForeignKey("scan_runs.id"), nullable=False)
    phase_name:       Mapped[str]            = mapped_column(String(50), nullable=False)
    status:           Mapped[str]            = mapped_column(String(20), default="pending")
    started_at:       Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    completed_at:     Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    items_processed:  Mapped[int]            = mapped_column(Integer, default=0)
    items_total:      Mapped[int]            = mapped_column(Integer, default=0)
    error_message:    Mapped[Optional[str]]  = mapped_column(Text, nullable=True)
    result_summary:   Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)

    scan_run: Mapped["ScanRun"] = relationship(back_populates="phases")

    __table_args__ = (
        UniqueConstraint("scan_run_id", "phase_name", name="uq_scan_phase"),
        Index("ix_scan_phases_run_id", "scan_run_id"),
    )


class Asset(Base):
    __tablename__ = "assets"

    id:           Mapped[int]   = mapped_column(Integer, primary_key=True)
    target_id:    Mapped[int]   = mapped_column(Integer, ForeignKey("targets.id"), nullable=False)
    first_seen:   Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    last_seen:    Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    last_scan_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    asset_type:   Mapped[str]   = mapped_column(String(20), nullable=False, default="subdomain")
    value:        Mapped[str]   = mapped_column(String(500), nullable=False)

    # Status
    is_alive:     Mapped[bool]  = mapped_column(Boolean, default=True)
    is_new:       Mapped[bool]  = mapped_column(Boolean, default=False)

    # DNS
    a_records:    Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    aaaa_records: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    cname:        Mapped[str]   = mapped_column(String(500), default="")
    cname_chain:  Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    mx_records:   Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    ns_records:   Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    txt_records:  Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    dns_resolves: Mapped[bool]  = mapped_column(Boolean, default=False)
    asn:          Mapped[str]   = mapped_column(String(50), default="")
    asn_org:      Mapped[str]   = mapped_column(String(255), default="")
    cloud_provider: Mapped[str] = mapped_column(String(50), default="")
    cdn:          Mapped[str]   = mapped_column(String(50), default="")

    # HTTP
    http_status:     Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    https_status:    Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    http_title:      Mapped[str]  = mapped_column(String(500), default="")
    https_title:     Mapped[str]  = mapped_column(String(500), default="")
    http_server:     Mapped[str]  = mapped_column(String(255), default="")
    technologies:    Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    redirect_chain:  Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    response_hash:   Mapped[str]  = mapped_column(String(64), default="")

    # Flags
    has_login_panel: Mapped[bool] = mapped_column(Boolean, default=False)
    has_admin_panel: Mapped[bool] = mapped_column(Boolean, default=False)

    # Takeover
    is_takeover_candidate: Mapped[bool] = mapped_column(Boolean, default=False)
    takeover_service:      Mapped[str]  = mapped_column(String(100), default="")
    takeover_confidence:   Mapped[str]  = mapped_column(String(20), default="")
    takeover_evidence:     Mapped[str]  = mapped_column(Text, default="")
    takeover_status:       Mapped[str]  = mapped_column(String(20), default="unverified")

    # Intelligence
    tags:            Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    interest_score:  Mapped[int]  = mapped_column(Integer, default=0)
    ai_priority_score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    ai_explanation:  Mapped[Optional[str]]   = mapped_column(Text, nullable=True)

    # Sources
    sources:      Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    source_count: Mapped[int]  = mapped_column(Integer, default=0)

    target:    Mapped["Target"]  = relationship(back_populates="assets")
    snapshots: Mapped[list["AssetSnapshot"]] = relationship(back_populates="asset", cascade="all, delete-orphan")
    findings:  Mapped[list["Finding"]]       = relationship(back_populates="asset")

    __table_args__ = (
        UniqueConstraint("target_id", "asset_type", "value", name="uq_asset"),
        Index("ix_assets_target_alive",    "target_id", "is_alive"),
        Index("ix_assets_target_takeover", "target_id", "is_takeover_candidate"),
        Index("ix_assets_target_new",      "target_id", "is_new"),
        Index("ix_assets_score",           "interest_score"),
        Index("ix_assets_tags",            "tags", postgresql_using="gin"),
        Index("ix_assets_sources",         "sources", postgresql_using="gin"),
    )


class AssetSnapshot(Base):
    __tablename__ = "asset_snapshots"

    id:           Mapped[int]   = mapped_column(Integer, primary_key=True)
    asset_id:     Mapped[int]   = mapped_column(Integer, ForeignKey("assets.id"), nullable=False)
    scan_run_id:  Mapped[int]   = mapped_column(Integer, nullable=False)
    created_at:   Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    is_alive:     Mapped[bool]  = mapped_column(Boolean, default=True)
    a_records:    Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    cname:        Mapped[str]   = mapped_column(String(500), default="")
    http_status:  Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    https_status: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    http_title:   Mapped[str]   = mapped_column(String(500), default="")
    technologies: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    is_takeover_candidate: Mapped[bool] = mapped_column(Boolean, default=False)
    cloud_provider: Mapped[str] = mapped_column(String(50), default="")
    response_hash:  Mapped[str] = mapped_column(String(64), default="")

    asset: Mapped["Asset"] = relationship(back_populates="snapshots")

    __table_args__ = (
        Index("ix_snapshots_asset_scan", "asset_id", "scan_run_id"),
    )


class AssetRelation(Base):
    __tablename__ = "asset_relations"

    id:               Mapped[int]  = mapped_column(Integer, primary_key=True)
    source_asset_id:  Mapped[int]  = mapped_column(Integer, ForeignKey("assets.id"), nullable=False)
    target_asset_id:  Mapped[int]  = mapped_column(Integer, ForeignKey("assets.id"), nullable=False)
    relation_type:    Mapped[str]  = mapped_column(String(50), nullable=False)
    created_at:       Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    __table_args__ = (
        UniqueConstraint("source_asset_id", "relation_type", name="uq_asset_relation"),
    )


class Finding(Base):
    __tablename__ = "findings"

    id:           Mapped[int]   = mapped_column(Integer, primary_key=True)
    target_id:    Mapped[int]   = mapped_column(Integer, ForeignKey("targets.id"), nullable=False)
    asset_id:     Mapped[int]   = mapped_column(Integer, ForeignKey("assets.id"), nullable=False)
    scan_run_id:  Mapped[int]   = mapped_column(Integer, nullable=False)
    created_at:   Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at:   Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    finding_type: Mapped[str]   = mapped_column(String(50), nullable=False)
    title:        Mapped[str]   = mapped_column(String(500), nullable=False)
    description:  Mapped[str]   = mapped_column(Text, default="")
    severity:     Mapped[str]   = mapped_column(String(20), nullable=False)
    confidence:   Mapped[str]   = mapped_column(String(20), default="medium")
    asset_value:  Mapped[str]   = mapped_column(String(500), default="")
    evidence:     Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)
    reproduction_steps: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)

    # AI enrichment
    ai_explanation:       Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    ai_priority_score:    Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    ai_bounty_likelihood: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    ai_suggested_action:  Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    status:  Mapped[str]  = mapped_column(String(20), default="open")
    notes:   Mapped[str]  = mapped_column(Text, default="")
    is_new:  Mapped[bool] = mapped_column(Boolean, default=True)

    target: Mapped["Target"] = relationship(back_populates="findings")
    asset:  Mapped["Asset"]  = relationship(back_populates="findings")

    __table_args__ = (
        UniqueConstraint("target_id", "asset_id", "finding_type", name="uq_finding"),
        Index("ix_findings_target_status",   "target_id", "status"),
        Index("ix_findings_target_type",     "target_id", "finding_type"),
        Index("ix_findings_priority",        "ai_priority_score"),
    )
```

---

## GAP 2 — api/assets.py (exact query implementation)

```python
# api/assets.py

from fastapi import APIRouter, Query
from sqlalchemy import select, and_, or_, func
from sqlalchemy.dialects.postgresql import array
from db.session import async_session
from db.models import Asset

router = APIRouter()


@router.get("/api/v1/targets/{target_id}/assets")
async def list_assets(
    target_id: int,
    alive:      bool | None = Query(None),
    tags:       str  | None = Query(None),        # "admin,takeover" → AND match
    cloud:      str  | None = Query(None),
    is_new:     bool | None = Query(None),
    min_score:  int  | None = Query(None),
    source:     str  | None = Query(None),
    search:     str  | None = Query(None),
    takeover:   bool | None = Query(None),
    sort:       str         = Query("interest_score"),
    order:      str         = Query("desc"),
    limit:      int         = Query(100, le=500),
    offset:     int         = Query(0),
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
        # Asset must contain ALL requested tags
        for tag in tags.split(","):
            tag = tag.strip()
            if tag:
                filters.append(Asset.tags.contains([tag]))
    if source:
        filters.append(Asset.sources.contains([source]))

    sort_col = {
        "interest_score": Asset.interest_score,
        "first_seen":     Asset.first_seen,
        "last_seen":      Asset.last_seen,
        "value":          Asset.value,
    }.get(sort, Asset.interest_score)

    order_fn = sort_col.desc() if order == "desc" else sort_col.asc()

    async with async_session() as session:
        total = (await session.execute(
            select(func.count(Asset.id)).where(and_(*filters))
        )).scalar_one()

        rows = (await session.execute(
            select(Asset)
            .where(and_(*filters))
            .order_by(order_fn)
            .limit(limit)
            .offset(offset)
        )).scalars().all()

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": rows,
    }


@router.get("/api/v1/assets/{asset_id}")
async def get_asset(asset_id: int):
    async with async_session() as session:
        asset = await session.get(Asset, asset_id)
        if not asset:
            raise HTTPException(404)
        return asset


@router.patch("/api/v1/assets/{asset_id}")
async def update_asset(asset_id: int, body: dict):
    # Only allow updating these fields
    allowed = {"takeover_status", "notes"}
    update_data = {k: v for k, v in body.items() if k in allowed}
    if not update_data:
        raise HTTPException(400, "No valid fields to update")

    async with async_session() as session:
        asset = await session.get(Asset, asset_id)
        if not asset:
            raise HTTPException(404)
        for k, v in update_data.items():
            setattr(asset, k, v)
        await session.commit()
        await session.refresh(asset)
        return asset
```

---

## GAP 3 — api/findings.py (exact query implementation)

```python
# api/findings.py

from fastapi import APIRouter, Query, HTTPException
from sqlalchemy import select, and_, func
from db.session import async_session
from db.models import Finding

router = APIRouter()

SEVERITY_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


@router.get("/api/v1/targets/{target_id}/findings")
async def list_findings(
    target_id:    int,
    status:       str  | None = Query(None),        # "open,investigating"
    finding_type: str  | None = Query(None),
    severity:     str  | None = Query(None),        # "high,critical"
    is_new:       bool | None = Query(None),
    sort:         str         = Query("ai_priority_score"),
    limit:        int         = Query(100, le=500),
    offset:       int         = Query(0),
):
    filters = [Finding.target_id == target_id]

    if status:
        statuses = [s.strip() for s in status.split(",")]
        filters.append(Finding.status.in_(statuses))
    if finding_type:
        filters.append(Finding.finding_type == finding_type)
    if severity:
        severities = [s.strip() for s in severity.split(",")]
        filters.append(Finding.severity.in_(severities))
    if is_new is not None:
        filters.append(Finding.is_new == is_new)

    sort_col = {
        "ai_priority_score": Finding.ai_priority_score.desc().nulls_last(),
        "created_at":        Finding.created_at.desc(),
        "severity":          Finding.severity.desc(),  # alphabetical — not ideal but simple
    }.get(sort, Finding.ai_priority_score.desc().nulls_last())

    async with async_session() as session:
        total = (await session.execute(
            select(func.count(Finding.id)).where(and_(*filters))
        )).scalar_one()

        rows = (await session.execute(
            select(Finding)
            .where(and_(*filters))
            .order_by(sort_col)
            .limit(limit)
            .offset(offset)
        )).scalars().all()

    # Sort by severity correctly if requested
    if sort == "severity":
        rows = sorted(rows, key=lambda f: SEVERITY_ORDER.get(f.severity, 0), reverse=True)

    return {"total": total, "items": rows}


@router.get("/api/v1/findings/{finding_id}")
async def get_finding(finding_id: int):
    async with async_session() as session:
        f = await session.get(Finding, finding_id)
        if not f:
            raise HTTPException(404)
        # Mark as viewed
        if f.is_new:
            f.is_new = False
            await session.commit()
        return f


@router.patch("/api/v1/findings/{finding_id}")
async def update_finding(finding_id: int, body: dict):
    allowed = {"status", "notes"}
    update_data = {k: v for k, v in body.items() if k in allowed}
    if not update_data:
        raise HTTPException(400, "No valid fields to update")

    valid_statuses = {"open", "investigating", "false_positive", "resolved", "reported"}
    if "status" in update_data and update_data["status"] not in valid_statuses:
        raise HTTPException(400, f"Invalid status. Must be one of: {valid_statuses}")

    async with async_session() as session:
        f = await session.get(Finding, finding_id)
        if not f:
            raise HTTPException(404)
        for k, v in update_data.items():
            setattr(f, k, v)
        await session.commit()
        await session.refresh(f)
        return f
```

---

## GAP 4 — api/changes.py

```python
# api/changes.py
# Returns findings of change types, grouped by scan run.
# Changes ARE findings — no separate table needed.

from fastapi import APIRouter, Query
from sqlalchemy import select, and_
from db.session import async_session
from db.models import Finding, ScanRun

router = APIRouter()

CHANGE_FINDING_TYPES = {
    "became_takeover_candidate", "cname_changed", "cloud_provider_changed",
    "came_alive", "went_dead", "content_changed", "new_tech_detected", "became_admin_panel"
}


@router.get("/api/v1/targets/{target_id}/changes")
async def list_changes(
    target_id:   int,
    scan_run_id: int | None = Query(None),   # filter to specific scan
    limit:       int        = Query(50, le=200),
    offset:      int        = Query(0),
):
    """
    Returns change findings grouped by scan run.
    Most recent changes first.
    """
    filters = [
        Finding.target_id == target_id,
        Finding.finding_type.in_(CHANGE_FINDING_TYPES),
    ]
    if scan_run_id:
        filters.append(Finding.scan_run_id == scan_run_id)

    async with async_session() as session:
        rows = (await session.execute(
            select(Finding)
            .where(and_(*filters))
            .order_by(Finding.created_at.desc())
            .limit(limit)
            .offset(offset)
        )).scalars().all()

    # Group by scan_run_id for frontend timeline display
    groups: dict[int, list] = {}
    for f in rows:
        groups.setdefault(f.scan_run_id, []).append(f)

    return {
        "groups": [
            {"scan_run_id": scan_id, "changes": findings}
            for scan_id, findings in groups.items()
        ]
    }
```

---

## GAP 5 — api/report.py

```python
# api/report.py

from fastapi import APIRouter, HTTPException, BackgroundTasks
from sqlalchemy import select
from db.session import async_session
from db.models import Target, Asset, Finding, ScanRun
from intelligence.ai import generate_full_report

router = APIRouter()


@router.post("/api/v1/targets/{target_id}/report")
async def generate_report(target_id: int, background_tasks: BackgroundTasks):
    """
    Triggers AI report generation in background.
    Returns immediately. Poll GET endpoint for result.
    """
    async with async_session() as session:
        target = await session.get(Target, target_id)
        if not target:
            raise HTTPException(404)

    background_tasks.add_task(_generate_and_store, target_id)
    return {"status": "generating", "target_id": target_id}


@router.get("/api/v1/targets/{target_id}/report")
async def get_report(target_id: int):
    """Returns the most recent completed scan's AI summary as the report."""
    async with async_session() as session:
        scan_run = (await session.execute(
            select(ScanRun)
            .where(ScanRun.target_id == target_id)
            .where(ScanRun.status.in_(["complete", "partial_success"]))
            .order_by(ScanRun.completed_at.desc())
        )).scalars().first()

        if not scan_run or not scan_run.ai_summary:
            raise HTTPException(404, "No report available. Run a scan first.")

        target = await session.get(Target, target_id)

    return {
        "target_name":   target.name,
        "generated_at":  scan_run.completed_at,
        "scan_run_id":   scan_run.id,
        "content":       scan_run.ai_summary,   # markdown string
    }


async def _generate_and_store(target_id: int):
    """Background task: generate full report and store in latest scan_run."""
    async with async_session() as session:
        target = await session.get(Target, target_id)
        scan_run = (await session.execute(
            select(ScanRun)
            .where(ScanRun.target_id == target_id)
            .where(ScanRun.status.in_(["complete", "partial_success"]))
            .order_by(ScanRun.completed_at.desc())
        )).scalars().first()

        if not scan_run:
            return

        findings = (await session.execute(
            select(Finding)
            .where(Finding.target_id == target_id)
            .where(Finding.status != "false_positive")
            .order_by(Finding.ai_priority_score.desc().nulls_last())
            .limit(100)
        )).scalars().all()

        assets = (await session.execute(
            select(Asset)
            .where(Asset.target_id == target_id)
            .where(Asset.is_alive == True)  # noqa
            .order_by(Asset.interest_score.desc())
            .limit(200)
        )).scalars().all()

    try:
        report_md = await generate_full_report(target, findings, assets)
        async with async_session() as session:
            sr = await session.get(ScanRun, scan_run.id)
            sr.ai_summary = report_md
            await session.commit()
    except Exception as e:
        import structlog
        structlog.get_logger().error("report_generation_failed",
            target_id=target_id, error=str(e))
```

---

## GAP 6 — api/targets.py (complete router)

```python
# api/targets.py

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from db.session import async_session
from db.models import Target

router = APIRouter()


class TargetCreate(BaseModel):
    name:                str
    root_domains:        list[str]
    program_url:         str = ""
    notes:               str = ""
    scan_interval_hours: int = 24


class TargetUpdate(BaseModel):
    name:                str | None = None
    notes:               str | None = None
    status:              str | None = None
    scan_interval_hours: int | None = None
    program_url:         str | None = None


@router.get("/api/v1/targets")
async def list_targets():
    async with async_session() as session:
        rows = (await session.execute(
            select(Target)
            .where(Target.status != "archived")
            .order_by(Target.created_at.desc())
        )).scalars().all()
    return rows


@router.post("/api/v1/targets", status_code=201)
async def create_target(body: TargetCreate):
    # Normalize root_domains: lowercase, strip whitespace
    domains = [d.lower().strip() for d in body.root_domains if d.strip()]
    if not domains:
        raise HTTPException(400, "At least one root domain required")

    async with async_session() as session:
        target = Target(
            name                = body.name,
            root_domains        = domains,
            program_url         = body.program_url,
            notes               = body.notes,
            scan_interval_hours = body.scan_interval_hours,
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
            raise HTTPException(404)
        return target


@router.patch("/api/v1/targets/{target_id}")
async def update_target(target_id: int, body: TargetUpdate):
    async with async_session() as session:
        target = await session.get(Target, target_id)
        if not target:
            raise HTTPException(404)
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
            raise HTTPException(404)
        target.status = "archived"
        await session.commit()
```

---

## GAP 7 — Periodic rescan scheduler

```python
# backend/worker.py — ADD to WorkerSettings (extend existing, don't replace)
# ARQ cron runs inside the worker process — no separate service needed.

from arq import cron as arq_cron
from datetime import datetime

async def scheduled_rescan(ctx):
    """
    Runs every hour. Finds targets due for rescan and enqueues them.
    "Due" = last_scanned_at + scan_interval_hours < now, or never scanned.
    """
    log = structlog.get_logger()
    now = datetime.utcnow()

    async with async_session() as session:
        from sqlalchemy import or_, text
        targets = (await session.execute(
            select(Target)
            .where(Target.status == "active")
            .where(
                or_(
                    Target.last_scanned_at == None,  # noqa
                    text(
                        "last_scanned_at + (scan_interval_hours * interval '1 hour') < NOW()"
                    ),
                )
            )
        )).scalars().all()

    if not targets:
        return

    redis = await create_pool(RedisSettings.from_dsn(settings.redis_url))
    enqueued = 0
    for target in targets:
        # Don't enqueue if already running
        async with async_session() as session:
            running = (await session.execute(
                select(ScanRun)
                .where(ScanRun.target_id == target.id)
                .where(ScanRun.status.in_(["queued", "running"]))
            )).scalar_one_or_none()

        if running:
            continue

        await redis.enqueue_job("run_scan", target.id, _job_id=f"scheduled_{target.id}_{int(now.timestamp())}")
        enqueued += 1
        log.info("scheduled_rescan_enqueued", target_id=target.id, target_name=target.name)

    await redis.aclose()
    log.info("scheduled_rescan_complete", enqueued=enqueued, checked=len(targets))


# In WorkerSettings — ADD cron_jobs:
class WorkerSettings:
    functions  = [run_scan]
    cron_jobs  = [
        arq_cron(scheduled_rescan, hour=None, minute={0, 30})  # runs every 30 min
    ]
    on_startup  = startup
    on_shutdown = shutdown
    redis_settings = RedisSettings.from_dsn(settings.redis_url)
    job_timeout    = 86400
    max_jobs       = settings.max_concurrent_scans
```

---

## GAP 8 — main.py (complete app factory)

```python
# backend/main.py

from contextlib import asynccontextmanager
import structlog
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from config import settings
from db.session import engine, Base
from api import targets, scans, assets, findings, changes, report, sse, health

log = structlog.get_logger()


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: create tables if they don't exist
    # In production, use Alembic. This is a fallback for dev.
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    log.info("app_started")
    yield
    log.info("app_stopped")


app = FastAPI(title="ReconAI", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount all routers
for module in [targets, scans, assets, findings, changes, report, sse, health]:
    app.include_router(module.router)
```

---

## GAP 9 — api/scans.py (missing GET endpoints)

```python
# api/scans.py — ADD these to the existing router (Patch 2 covered POST)

@router.get("/api/v1/targets/{target_id}/scans")
async def list_scans(target_id: int, limit: int = Query(10, le=50)):
    async with async_session() as session:
        rows = (await session.execute(
            select(ScanRun)
            .where(ScanRun.target_id == target_id)
            .order_by(ScanRun.created_at.desc())
            .limit(limit)
        )).scalars().all()
    return rows


@router.get("/api/v1/scans/{scan_run_id}")
async def get_scan(scan_run_id: int):
    async with async_session() as session:
        scan_run = await session.get(ScanRun, scan_run_id)
        if not scan_run:
            raise HTTPException(404)

        phases = (await session.execute(
            select(ScanPhase)
            .where(ScanPhase.scan_run_id == scan_run_id)
            .order_by(ScanPhase.id)
        )).scalars().all()

    return {**scan_run.__dict__, "phases": phases}


@router.delete("/api/v1/scans/{scan_run_id}")
async def cancel_scan(scan_run_id: int):
    """
    Best-effort cancellation. Marks scan as failed in DB.
    ARQ job may still be running — it will exit on next checkpoint.
    Add a cancel flag check in orchestrator if hard cancel is needed.
    """
    async with async_session() as session:
        scan_run = await session.get(ScanRun, scan_run_id)
        if not scan_run:
            raise HTTPException(404)
        if scan_run.status not in ("queued", "running"):
            raise HTTPException(400, f"Scan is {scan_run.status}, cannot cancel")
        scan_run.status = "failed"
        scan_run.error_message = "Cancelled by user"
        await session.commit()
    return {"status": "cancelled"}
```

---

## SUMMARY

| Gap | File | Type |
|-----|------|------|
| 1 | db/models.py          | Complete SQLAlchemy implementation |
| 2 | api/assets.py         | Full filterable query router |
| 3 | api/findings.py       | Full filterable query router |
| 4 | api/changes.py        | Change feed (reuses Finding table) |
| 5 | api/report.py         | Generate + retrieve report |
| 6 | api/targets.py        | Complete CRUD router |
| 7 | backend/worker.py     | ARQ cron for periodic rescans |
| 8 | backend/main.py       | Complete app factory |
| 9 | api/scans.py          | GET scan list + detail + cancel |

No new files. No new architecture. All gaps in existing specified files.
