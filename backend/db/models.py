from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from db.session import Base


def utc_now() -> datetime:
    return datetime.now(UTC)


class Target(Base):
    __tablename__ = "targets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    root_domains: Mapped[list[str]] = mapped_column(ARRAY(String), nullable=False)
    program_url: Mapped[str] = mapped_column(String(500), default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(20), default="active", index=True)
    scan_interval_hours: Mapped[int] = mapped_column(Integer, default=24)
    last_scanned_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    asset_count: Mapped[int] = mapped_column(Integer, default=0)
    alive_count: Mapped[int] = mapped_column(Integer, default=0)
    finding_count: Mapped[int] = mapped_column(Integer, default=0)
    open_finding_count: Mapped[int] = mapped_column(Integer, default=0)

    scan_runs: Mapped[list[ScanRun]] = relationship(
        back_populates="target", cascade="all, delete-orphan"
    )
    assets: Mapped[list[Asset]] = relationship(
        back_populates="target", cascade="all, delete-orphan"
    )
    findings: Mapped[list[Finding]] = relationship(
        back_populates="target", cascade="all, delete-orphan"
    )


class ScanRun(Base):
    __tablename__ = "scan_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    triggered_by: Mapped[str] = mapped_column(String(40), default="manual")
    status: Mapped[str] = mapped_column(String(30), default="queued")
    current_phase: Mapped[str] = mapped_column(String(50), default="subdomain")
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    subdomains_found: Mapped[int] = mapped_column(Integer, default=0)
    assets_new: Mapped[int] = mapped_column(Integer, default=0)
    assets_changed: Mapped[int] = mapped_column(Integer, default=0)
    assets_gone: Mapped[int] = mapped_column(Integer, default=0)
    findings_created: Mapped[int] = mapped_column(Integer, default=0)
    ai_summary: Mapped[str | None] = mapped_column(Text, nullable=True)

    target: Mapped[Target] = relationship(back_populates="scan_runs")
    phases: Mapped[list[ScanPhase]] = relationship(
        back_populates="scan_run", cascade="all, delete-orphan"
    )

    __table_args__ = (Index("ix_scan_runs_target_status", "target_id", "status"),)


class ScanPhase(Base):
    __tablename__ = "scan_phases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_run_id: Mapped[int] = mapped_column(ForeignKey("scan_runs.id"), nullable=False)
    phase_name: Mapped[str] = mapped_column(String(50), nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="pending")
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    items_processed: Mapped[int] = mapped_column(Integer, default=0)
    items_total: Mapped[int] = mapped_column(Integer, default=0)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    result_summary: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)

    scan_run: Mapped[ScanRun] = relationship(back_populates="phases")

    __table_args__ = (
        UniqueConstraint("scan_run_id", "phase_name", name="uq_scan_phase"),
        Index("ix_scan_phases_run_phase", "scan_run_id", "phase_name"),
    )


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), nullable=False)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
    last_scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scan_runs.id", name="fk_assets_last_scan_id_scan_runs"),
        nullable=True,
    )

    asset_type: Mapped[str] = mapped_column(String(30), default="subdomain")
    value: Mapped[str] = mapped_column(String(500), nullable=False)
    is_alive: Mapped[bool] = mapped_column(Boolean, default=False)
    is_new: Mapped[bool] = mapped_column(Boolean, default=False)

    a_records: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    aaaa_records: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    cname: Mapped[str] = mapped_column(String(500), default="")
    cname_chain: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    mx_records: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    ns_records: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    txt_records: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    dns_resolves: Mapped[bool] = mapped_column(Boolean, default=False)
    asn: Mapped[str] = mapped_column(String(50), default="")
    asn_org: Mapped[str] = mapped_column(String(255), default="")
    cloud_provider: Mapped[str] = mapped_column(String(50), default="")
    cdn: Mapped[str] = mapped_column(String(50), default="")

    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    https_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    http_title: Mapped[str] = mapped_column(String(500), default="")
    https_title: Mapped[str] = mapped_column(String(500), default="")
    http_server: Mapped[str] = mapped_column(String(255), default="")
    technologies: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    redirect_chain: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    response_hash: Mapped[str] = mapped_column(String(64), default="")

    has_login_panel: Mapped[bool] = mapped_column(Boolean, default=False)
    has_admin_panel: Mapped[bool] = mapped_column(Boolean, default=False)
    is_takeover_candidate: Mapped[bool] = mapped_column(Boolean, default=False)
    takeover_service: Mapped[str] = mapped_column(String(100), default="")
    takeover_confidence: Mapped[str] = mapped_column(String(20), default="")
    takeover_evidence: Mapped[str] = mapped_column(Text, default="")
    takeover_status: Mapped[str] = mapped_column(String(20), default="unverified")

    tags: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    interest_score: Mapped[int] = mapped_column(Integer, default=0)
    ai_priority_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ai_explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    sources: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    source_count: Mapped[int] = mapped_column(Integer, default=0)

    target: Mapped[Target] = relationship(back_populates="assets")
    snapshots: Mapped[list[AssetSnapshot]] = relationship(
        back_populates="asset", cascade="all, delete-orphan"
    )
    findings: Mapped[list[Finding]] = relationship(back_populates="asset")

    __table_args__ = (
        UniqueConstraint("target_id", "asset_type", "value", name="uq_asset"),
        Index("ix_assets_target_alive", "target_id", "is_alive"),
        Index(
            "ix_assets_target_takeover",
            "target_id",
            "is_takeover_candidate",
            postgresql_where=text("is_takeover_candidate = true"),
        ),
        Index(
            "ix_assets_target_is_new",
            "target_id",
            "is_new",
            postgresql_where=text("is_new = true"),
        ),
        Index("ix_assets_score", text("interest_score DESC")),
        Index("ix_assets_tags", "tags", postgresql_using="gin"),
        Index("ix_assets_sources", "sources", postgresql_using="gin"),
    )


class AssetSnapshot(Base):
    __tablename__ = "asset_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), nullable=False)
    scan_run_id: Mapped[int] = mapped_column(
        ForeignKey(
            "scan_runs.id",
            name="fk_asset_snapshots_scan_run_id_scan_runs",
        ),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
    is_alive: Mapped[bool] = mapped_column(Boolean, default=False)
    a_records: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    cname: Mapped[str] = mapped_column(String(500), default="")
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    https_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    http_title: Mapped[str] = mapped_column(String(500), default="")
    technologies: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    is_takeover_candidate: Mapped[bool] = mapped_column(Boolean, default=False)
    cloud_provider: Mapped[str] = mapped_column(String(50), default="")
    response_hash: Mapped[str] = mapped_column(String(64), default="")

    asset: Mapped[Asset] = relationship(back_populates="snapshots")

    __table_args__ = (Index("ix_snapshots_asset_scan", "asset_id", "scan_run_id"),)


class AssetRelation(Base):
    __tablename__ = "asset_relations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_asset_id: Mapped[int] = mapped_column(
        ForeignKey("assets.id"), nullable=False
    )
    target_asset_id: Mapped[int] = mapped_column(
        ForeignKey("assets.id"), nullable=False
    )
    relation_type: Mapped[str] = mapped_column(String(50), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )

    __table_args__ = (
        UniqueConstraint("source_asset_id", "relation_type", name="uq_asset_relation"),
    )


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), nullable=False)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), nullable=False)
    scan_run_id: Mapped[int] = mapped_column(
        ForeignKey("scan_runs.id", name="fk_findings_scan_run_id_scan_runs"),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now
    )
    finding_type: Mapped[str] = mapped_column(String(50), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    confidence: Mapped[str] = mapped_column(String(20), default="medium")
    asset_value: Mapped[str] = mapped_column(String(500), default="")
    evidence: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    reproduction_steps: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    ai_explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_priority_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ai_bounty_likelihood: Mapped[str | None] = mapped_column(String(20), nullable=True)
    ai_suggested_action: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="open")
    notes: Mapped[str] = mapped_column(Text, default="")
    is_new: Mapped[bool] = mapped_column(Boolean, default=True)

    target: Mapped[Target] = relationship(back_populates="findings")
    asset: Mapped[Asset] = relationship(back_populates="findings")

    __table_args__ = (
        UniqueConstraint("target_id", "asset_id", "finding_type", name="uq_finding"),
        Index("ix_findings_target_status", "target_id", "status"),
        Index("ix_findings_target_type", "target_id", "finding_type"),
        Index("ix_findings_priority", "ai_priority_score"),
    )
