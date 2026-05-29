from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Any

import structlog
from fastapi import APIRouter, HTTPException, status
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from db.models import Asset, AssetSnapshot, Finding, ScanRun, Target
from db.session import async_session
from recon.phases.scoring import score_asset

log = structlog.get_logger()
router = APIRouter()

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {severity: index for index, severity in enumerate(SEVERITIES)}
CHANGE_FINDING_TYPES = {
    "new_asset",
    "disappeared_asset",
    "dns_records_changed",
    "cname_changed",
    "technology_changed",
    "new_technology",
    "takeover_status_changed",
    "became_takeover_candidate",
    "came_alive",
    "went_dead",
    "content_changed",
}
DNS_CHANGE_TYPES = {"dns_records_changed", "cname_changed"}
TECH_CHANGE_TYPES = {"technology_changed", "new_technology"}
TOP_LIMIT = 10


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _duration_seconds(start: datetime | None, end: datetime | None) -> int | None:
    if start is None or end is None:
        return None
    if start.tzinfo is None and end.tzinfo is not None:
        end = end.replace(tzinfo=None)
    if start.tzinfo is not None and end.tzinfo is None:
        start = start.replace(tzinfo=None)
    return max(0, int((end - start).total_seconds()))


def _human_duration(seconds: int | None) -> str:
    if seconds is None:
        return "unknown"
    minutes, remainder = divmod(seconds, 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours}h {minutes}m {remainder}s"
    if minutes:
        return f"{minutes}m {remainder}s"
    return f"{remainder}s"


def _scan_duration(scan_run: ScanRun | None, generated_at: datetime) -> dict[str, Any]:
    if scan_run is None:
        return {"seconds": None, "human": "unknown"}
    seconds = _duration_seconds(scan_run.created_at, scan_run.completed_at or generated_at)
    return {"seconds": seconds, "human": _human_duration(seconds)}


def _validate_positive(identifier: int, label: str) -> None:
    if identifier < 1:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"{label} must be positive",
        )


def _snapshot_for(
    asset: Asset,
    snapshots_by_asset_id: dict[int, AssetSnapshot],
) -> AssetSnapshot | None:
    return snapshots_by_asset_id.get(asset.id)


def _is_alive(asset: Asset, snapshots_by_asset_id: dict[int, AssetSnapshot]) -> bool:
    snapshot = _snapshot_for(asset, snapshots_by_asset_id)
    return bool(snapshot.is_alive if snapshot is not None else asset.is_alive)


def _is_cloud(asset: Asset, snapshots_by_asset_id: dict[int, AssetSnapshot]) -> bool:
    snapshot = _snapshot_for(asset, snapshots_by_asset_id)
    provider = snapshot.cloud_provider if snapshot is not None else asset.cloud_provider
    return bool(provider or "cloud" in set(asset.tags or []))


def _is_takeover_candidate(
    asset: Asset,
    snapshots_by_asset_id: dict[int, AssetSnapshot],
) -> bool:
    snapshot = _snapshot_for(asset, snapshots_by_asset_id)
    return bool(
        snapshot.is_takeover_candidate
        if snapshot is not None
        else asset.is_takeover_candidate
    )


def _asset_summary(
    assets: list[Asset],
    snapshots_by_asset_id: dict[int, AssetSnapshot],
) -> dict[str, int]:
    return {
        "total_assets": len(assets),
        "alive_assets": sum(1 for asset in assets if _is_alive(asset, snapshots_by_asset_id)),
        "cloud_assets": sum(1 for asset in assets if _is_cloud(asset, snapshots_by_asset_id)),
        "admin_assets": sum(
            1
            for asset in assets
            if asset.has_admin_panel or "admin" in set(asset.tags or [])
        ),
        "staging_assets": sum(
            1
            for asset in assets
            if "staging" in set(asset.tags or [])
        ),
    }


def _takeover_summary(
    assets: list[Asset],
    snapshots_by_asset_id: dict[int, AssetSnapshot],
) -> dict[str, Any]:
    candidates = [
        asset for asset in assets if _is_takeover_candidate(asset, snapshots_by_asset_id)
    ]
    confidence_counts = Counter((asset.takeover_confidence or "unknown") for asset in candidates)
    candidate_assets = [
        {
            "asset_id": asset.id,
            "asset": asset.value,
            "service": asset.takeover_service or "",
            "confidence": asset.takeover_confidence or "unknown",
            "status": asset.takeover_status or "",
            "interest_score": asset.interest_score,
        }
        for asset in sorted(
            candidates,
            key=lambda item: (
                -{"high": 3, "medium": 2, "low": 1}.get(
                    (item.takeover_confidence or "").lower(),
                    0,
                ),
                item.value,
            ),
        )
    ]
    return {
        "candidate_count": len(candidates),
        "candidate_assets": candidate_assets,
        "confidence_levels": dict(sorted(confidence_counts.items())),
    }


def _finding_payload(finding: Finding) -> dict[str, Any]:
    return {
        "finding_id": finding.id,
        "asset_id": finding.asset_id,
        "asset": finding.asset_value,
        "type": finding.finding_type,
        "title": finding.title,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "status": finding.status,
        "ai_priority_score": finding.ai_priority_score,
        "created_at": _iso(finding.created_at),
        "updated_at": _iso(finding.updated_at),
    }


def _findings_summary(findings: list[Finding]) -> dict[str, Any]:
    severity_counts = Counter((finding.severity or "info").lower() for finding in findings)
    type_counts = Counter(finding.finding_type for finding in findings)
    top_findings = sorted(
        findings,
        key=lambda finding: (
            SEVERITY_RANK.get((finding.severity or "info").lower(), len(SEVERITIES)),
            -(finding.ai_priority_score or 0),
            finding.created_at,
            finding.id,
        ),
    )[:TOP_LIMIT]
    return {
        "findings_by_severity": {
            severity: int(severity_counts.get(severity, 0)) for severity in SEVERITIES
        },
        "findings_by_type": dict(sorted(type_counts.items())),
        "top_findings": [_finding_payload(finding) for finding in top_findings],
    }


def _change_summary(
    scan_run: ScanRun | None,
    change_findings: list[Finding],
) -> dict[str, Any]:
    change_type_counts = Counter(finding.finding_type for finding in change_findings)
    new_asset_count = int(scan_run.assets_new if scan_run is not None else 0)
    disappeared_asset_count = int(scan_run.assets_gone if scan_run is not None else 0)
    new_asset_count = max(new_asset_count, change_type_counts.get("new_asset", 0))
    disappeared_asset_count = max(
        disappeared_asset_count,
        change_type_counts.get("disappeared_asset", 0),
    )

    change_assets = [
        _finding_payload(finding)
        for finding in sorted(
            change_findings,
            key=lambda finding: (finding.created_at, finding.id),
            reverse=True,
        )[:TOP_LIMIT]
    ]
    return {
        "new_assets": new_asset_count,
        "disappeared_assets": disappeared_asset_count,
        "dns_changes": sum(change_type_counts.get(kind, 0) for kind in DNS_CHANGE_TYPES),
        "technology_changes": sum(
            change_type_counts.get(kind, 0) for kind in TECH_CHANGE_TYPES
        ),
        "change_counts_by_type": dict(sorted(change_type_counts.items())),
        "changed_assets": change_assets,
    }


def _top_assets(assets: list[Asset]) -> list[dict[str, Any]]:
    scored_assets: list[dict[str, Any]] = []
    for asset in assets:
        result = score_asset(asset)
        scored_assets.append(
            {
                "asset_id": asset.id,
                "asset": asset.value,
                "asset_type": asset.asset_type,
                "score": result.score,
                "stored_interest_score": asset.interest_score,
                "priority": result.priority,
                "is_alive": asset.is_alive,
                "tags": list(asset.tags or []),
                "score_reasons": [
                    {"reason": reason.reason, "points": reason.points}
                    for reason in result.reasons
                ],
            }
        )

    return sorted(
        scored_assets,
        key=lambda item: (-int(item["score"]), item["asset"]),
    )[:TOP_LIMIT]


def _target_summary(
    report_type: str,
    target: Target,
    scan_run: ScanRun | None,
    generated_at: datetime,
    asset_summary: dict[str, int],
    findings: list[Finding],
) -> dict[str, Any]:
    duration = _scan_duration(scan_run, generated_at)
    return {
        "target_id": target.id,
        "target": target.name,
        "root_domains": list(target.root_domains or []),
        "report_type": report_type,
        "scan_id": scan_run.id if scan_run is not None else None,
        "scan_status": scan_run.status if scan_run is not None else None,
        "scan_date": _iso(scan_run.created_at if scan_run is not None else None),
        "scan_completed_at": _iso(scan_run.completed_at if scan_run is not None else None),
        "scan_duration_seconds": duration["seconds"],
        "scan_duration": duration["human"],
        "asset_counts": {
            **asset_summary,
            "target_recorded_assets": target.asset_count,
            "target_recorded_alive": target.alive_count,
            "findings": len(findings),
            "open_findings": sum(1 for finding in findings if finding.status == "open"),
        },
    }


def _compose_report(
    *,
    report_type: str,
    target: Target,
    scan_run: ScanRun | None,
    assets: list[Asset],
    findings: list[Finding],
    change_findings: list[Finding],
    snapshots_by_asset_id: dict[int, AssetSnapshot],
    generated_at: datetime,
) -> dict[str, Any]:
    asset_summary = _asset_summary(assets, snapshots_by_asset_id)
    return {
        "metadata": {
            "report_type": report_type,
            "generated_at": generated_at.isoformat(),
            "target_id": target.id,
            "scan_id": scan_run.id if scan_run is not None else None,
        },
        "target_summary": _target_summary(
            report_type,
            target,
            scan_run,
            generated_at,
            asset_summary,
            findings,
        ),
        "asset_summary": asset_summary,
        "takeover_summary": _takeover_summary(assets, snapshots_by_asset_id),
        "findings_summary": _findings_summary(findings),
        "change_summary": _change_summary(scan_run, change_findings),
        "top_assets": _top_assets(assets),
    }


def _md(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        return ", ".join(str(item) for item in value)
    return str(value).replace("\n", " ").replace("|", "\\|").strip()


def _table(headers: list[str], rows: list[list[Any]]) -> str:
    if not rows:
        return "None\n"
    header_line = "| " + " | ".join(_md(header) for header in headers) + " |"
    separator = "| " + " | ".join("---" for _ in headers) + " |"
    row_lines = [
        "| " + " | ".join(_md(value) for value in row) + " |"
        for row in rows
    ]
    return "\n".join([header_line, separator, *row_lines]) + "\n"


def _count_rows(counts: dict[str, int]) -> list[list[Any]]:
    return [[key, value] for key, value in counts.items()]


def _format_reasons(reasons: list[dict[str, Any]]) -> str:
    if not reasons:
        return ""
    return "; ".join(
        f"{reason['reason']} ({reason['points']:+d})" for reason in reasons[:5]
    )


def _render_markdown(report: dict[str, Any]) -> str:
    title = "Scan Report" if report["metadata"]["report_type"] == "scan" else "Target Report"
    target = report["target_summary"]
    takeover = report["takeover_summary"]
    findings = report["findings_summary"]
    changes = report["change_summary"]

    lines = [
        f"# ReconAI {title}",
        "",
        f"Generated: {_md(report['metadata']['generated_at'])}",
        "",
        "## Target Summary",
        _table(
            ["Field", "Value"],
            [
                ["Target", target["target"]],
                ["Root domains", target["root_domains"]],
                ["Report type", target["report_type"]],
                ["Scan ID", target["scan_id"]],
                ["Scan status", target["scan_status"]],
                ["Scan date", target["scan_date"]],
                ["Scan duration", target["scan_duration"]],
                ["Total assets", target["asset_counts"]["total_assets"]],
                ["Alive assets", target["asset_counts"]["alive_assets"]],
                ["Findings", target["asset_counts"]["findings"]],
            ],
        ),
        "## Asset Summary",
        _table(["Metric", "Count"], _count_rows(report["asset_summary"])),
        "## Takeover Summary",
        _table(
            ["Metric", "Value"],
            [["Candidate count", takeover["candidate_count"]]],
        ),
        "### Confidence Levels",
        _table(["Confidence", "Count"], _count_rows(takeover["confidence_levels"])),
        "### Candidate Assets",
        _table(
            ["Asset", "Service", "Confidence", "Status", "Score"],
            [
                [
                    asset["asset"],
                    asset["service"],
                    asset["confidence"],
                    asset["status"],
                    asset["interest_score"],
                ]
                for asset in takeover["candidate_assets"][:TOP_LIMIT]
            ],
        ),
        "## Findings Summary",
        "### Findings by Severity",
        _table(
            ["Severity", "Count"],
            _count_rows(findings["findings_by_severity"]),
        ),
        "### Findings by Type",
        _table(["Type", "Count"], _count_rows(findings["findings_by_type"])),
        "### Top Findings",
        _table(
            ["Severity", "Type", "Asset", "Title", "Status", "AI Score"],
            [
                [
                    finding["severity"],
                    finding["type"],
                    finding["asset"],
                    finding["title"],
                    finding["status"],
                    finding["ai_priority_score"],
                ]
                for finding in findings["top_findings"]
            ],
        ),
        "## Change Summary",
        _table(
            ["Metric", "Count"],
            [
                ["New assets", changes["new_assets"]],
                ["Disappeared assets", changes["disappeared_assets"]],
                ["DNS changes", changes["dns_changes"]],
                ["Technology changes", changes["technology_changes"]],
            ],
        ),
        "### Change Types",
        _table(["Type", "Count"], _count_rows(changes["change_counts_by_type"])),
        "### Changed Assets",
        _table(
            ["Type", "Asset", "Title", "Severity"],
            [
                [
                    change["type"],
                    change["asset"],
                    change["title"],
                    change["severity"],
                ]
                for change in changes["changed_assets"]
            ],
        ),
        "## Top Assets",
        _table(
            ["Asset", "Score", "Priority", "Tags", "Score reasons"],
            [
                [
                    asset["asset"],
                    asset["score"],
                    asset["priority"],
                    asset["tags"],
                    _format_reasons(asset["score_reasons"]),
                ]
                for asset in report["top_assets"]
            ],
        ),
    ]
    return "\n".join(lines).strip() + "\n"


async def _load_scan_assets(
    scan_id: int,
    target_id: int,
) -> tuple[list[Asset], dict[int, AssetSnapshot]]:
    async with async_session() as session:
        rows = (
            await session.execute(
                select(Asset, AssetSnapshot)
                .join(AssetSnapshot, AssetSnapshot.asset_id == Asset.id)
                .where(Asset.target_id == target_id)
                .where(AssetSnapshot.scan_run_id == scan_id)
                .order_by(Asset.value.asc(), AssetSnapshot.id.desc())
            )
        ).all()

        assets: list[Asset] = []
        snapshots_by_asset_id: dict[int, AssetSnapshot] = {}
        seen: set[int] = set()
        for asset, snapshot in rows:
            if asset.id in seen:
                continue
            seen.add(asset.id)
            assets.append(asset)
            snapshots_by_asset_id[asset.id] = snapshot

        if assets:
            return assets, snapshots_by_asset_id

        fallback_assets = (
            await session.execute(
                select(Asset)
                .where(Asset.target_id == target_id)
                .where(Asset.last_scan_id == scan_id)
                .order_by(Asset.value.asc())
            )
        ).scalars().all()
        return list(fallback_assets), {}


async def _build_scan_report(scan_id: int) -> dict[str, Any]:
    _validate_positive(scan_id, "scan id")
    generated_at = _now()

    async with async_session() as session:
        scan_run = await session.get(ScanRun, scan_id)
        if scan_run is None:
            log.info("report_scan_not_found", scan_id=scan_id)
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="scan not found",
            )

        target = await session.get(Target, scan_run.target_id)
        if target is None:
            log.info("report_scan_target_not_found", scan_id=scan_id)
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="target not found",
            )

        findings = (
            await session.execute(
                select(Finding)
                .where(Finding.scan_run_id == scan_id)
                .order_by(Finding.created_at.desc(), Finding.id.desc())
            )
        ).scalars().all()

    assets, snapshots_by_asset_id = await _load_scan_assets(scan_id, target.id)
    change_findings = [
        finding for finding in findings if finding.finding_type in CHANGE_FINDING_TYPES
    ]
    return _compose_report(
        report_type="scan",
        target=target,
        scan_run=scan_run,
        assets=assets,
        findings=list(findings),
        change_findings=change_findings,
        snapshots_by_asset_id=snapshots_by_asset_id,
        generated_at=generated_at,
    )


async def _build_target_report(target_id: int) -> dict[str, Any]:
    _validate_positive(target_id, "target id")
    generated_at = _now()

    async with async_session() as session:
        target = await session.get(Target, target_id)
        if target is None:
            log.info("report_target_not_found", target_id=target_id)
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="target not found",
            )

        latest_scan = (
            await session.execute(
                select(ScanRun)
                .where(ScanRun.target_id == target_id)
                .order_by(ScanRun.created_at.desc(), ScanRun.id.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        assets = (
            await session.execute(
                select(Asset)
                .where(Asset.target_id == target_id)
                .order_by(Asset.value.asc())
            )
        ).scalars().all()
        findings = (
            await session.execute(
                select(Finding)
                .where(Finding.target_id == target_id)
                .order_by(Finding.created_at.desc(), Finding.id.desc())
            )
        ).scalars().all()

    latest_scan_id = latest_scan.id if latest_scan is not None else None
    change_findings = [
        finding
        for finding in findings
        if finding.finding_type in CHANGE_FINDING_TYPES
        and (latest_scan_id is None or finding.scan_run_id == latest_scan_id)
    ]
    return _compose_report(
        report_type="target",
        target=target,
        scan_run=latest_scan,
        assets=list(assets),
        findings=list(findings),
        change_findings=change_findings,
        snapshots_by_asset_id={},
        generated_at=generated_at,
    )


async def _json_response(report: dict[str, Any]) -> JSONResponse:
    return JSONResponse(content=report)


async def _markdown_response(report: dict[str, Any]) -> PlainTextResponse:
    return PlainTextResponse(
        content=_render_markdown(report),
        media_type="text/markdown; charset=utf-8",
    )


async def _handle_report_error(
    exc: Exception,
    *,
    report_type: str,
    report_format: str,
    identifier: int,
) -> None:
    if isinstance(exc, HTTPException):
        raise exc
    if isinstance(exc, SQLAlchemyError):
        log.error(
            "report_generation_database_failed",
            report_type=report_type,
            report_format=report_format,
            identifier=identifier,
            error=str(exc),
            error_type=type(exc).__name__,
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="failed to generate report",
        ) from exc

    log.error(
        "report_generation_failed",
        report_type=report_type,
        report_format=report_format,
        identifier=identifier,
        error=str(exc),
        error_type=type(exc).__name__,
        exc_info=True,
    )
    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="failed to generate report",
    ) from exc


@router.get("/reports/scans/{scan_id}.md", response_class=PlainTextResponse)
async def get_scan_report_markdown(scan_id: int) -> PlainTextResponse:
    log.info("report_generation_requested", report_type="scan", format="markdown", scan_id=scan_id)
    try:
        report = await _build_scan_report(scan_id)
    except Exception as exc:
        await _handle_report_error(
            exc,
            report_type="scan",
            report_format="markdown",
            identifier=scan_id,
        )

    log.info("report_generation_complete", report_type="scan", format="markdown", scan_id=scan_id)
    return await _markdown_response(report)


@router.get("/reports/scans/{scan_id}.json", response_class=JSONResponse)
async def get_scan_report_json(scan_id: int) -> JSONResponse:
    log.info("report_generation_requested", report_type="scan", format="json", scan_id=scan_id)
    try:
        report = await _build_scan_report(scan_id)
    except Exception as exc:
        await _handle_report_error(
            exc,
            report_type="scan",
            report_format="json",
            identifier=scan_id,
        )

    log.info("report_generation_complete", report_type="scan", format="json", scan_id=scan_id)
    return await _json_response(report)


@router.get("/reports/targets/{target_id}.md", response_class=PlainTextResponse)
async def get_target_report_markdown(target_id: int) -> PlainTextResponse:
    log.info(
        "report_generation_requested",
        report_type="target",
        format="markdown",
        target_id=target_id,
    )
    try:
        report = await _build_target_report(target_id)
    except Exception as exc:
        await _handle_report_error(
            exc,
            report_type="target",
            report_format="markdown",
            identifier=target_id,
        )

    log.info(
        "report_generation_complete",
        report_type="target",
        format="markdown",
        target_id=target_id,
    )
    return await _markdown_response(report)


@router.get("/reports/targets/{target_id}.json", response_class=JSONResponse)
async def get_target_report_json(target_id: int) -> JSONResponse:
    log.info(
        "report_generation_requested",
        report_type="target",
        format="json",
        target_id=target_id,
    )
    try:
        report = await _build_target_report(target_id)
    except Exception as exc:
        await _handle_report_error(
            exc,
            report_type="target",
            report_format="json",
            identifier=target_id,
        )

    log.info(
        "report_generation_complete",
        report_type="target",
        format="json",
        target_id=target_id,
    )
    return await _json_response(report)
