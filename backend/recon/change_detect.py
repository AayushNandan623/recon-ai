from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import func, select, true
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from db.models import Asset, AssetSnapshot, Finding, ScanRun, Target
from db.session import async_session

log = structlog.get_logger()

CHANGE_FINDING_META: dict[str, tuple[str, str]] = {
    "new_asset": ("info", "New asset discovered"),
    "disappeared_asset": ("low", "Asset disappeared from current scan"),
    "dns_records_changed": ("medium", "DNS records changed"),
    "cname_changed": ("medium", "CNAME changed"),
    "technology_changed": ("low", "Technology fingerprint changed"),
    "new_technology": ("low", "New technology detected"),
    "takeover_status_changed": ("high", "Takeover status changed"),
    "became_takeover_candidate": ("critical", "Asset became a takeover candidate"),
    "came_alive": ("low", "Asset became alive"),
    "went_dead": ("info", "Asset stopped resolving or responding"),
    "content_changed": ("low", "HTTP response content changed"),
}


@dataclass(frozen=True)
class ChangeRecord:
    asset_id: int
    asset_value: str
    change_type: str
    severity: str
    reason: str
    evidence: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _now_utc() -> datetime:
    return datetime.now(UTC)


def _sorted(values: list[str] | None) -> list[str]:
    return sorted(str(value) for value in (values or []) if value)


def _snapshot_payload(snapshot: AssetSnapshot | None) -> dict[str, Any] | None:
    if snapshot is None:
        return None
    return {
        "scan_run_id": snapshot.scan_run_id,
        "is_alive": snapshot.is_alive,
        "a_records": _sorted(snapshot.a_records),
        "cname": snapshot.cname or "",
        "http_status": snapshot.http_status,
        "https_status": snapshot.https_status,
        "http_title": snapshot.http_title or "",
        "technologies": _sorted(snapshot.technologies),
        "is_takeover_candidate": snapshot.is_takeover_candidate,
        "cloud_provider": snapshot.cloud_provider or "",
        "response_hash": snapshot.response_hash or "",
    }


def _asset_payload(asset: Asset) -> dict[str, Any]:
    return {
        "asset_id": asset.id,
        "asset_value": asset.value,
        "is_new": asset.is_new,
        "last_scan_id": asset.last_scan_id,
        "is_alive": asset.is_alive,
        "dns_resolves": asset.dns_resolves,
        "a_records": _sorted(asset.a_records),
        "cname": asset.cname or "",
        "technologies": _sorted(asset.technologies),
        "is_takeover_candidate": asset.is_takeover_candidate,
        "takeover_status": asset.takeover_status or "",
    }


def _change(
    asset: Asset,
    change_type: str,
    reason: str,
    *,
    current: AssetSnapshot | None = None,
    previous: AssetSnapshot | None = None,
    extra: dict[str, Any] | None = None,
) -> ChangeRecord:
    severity, title = CHANGE_FINDING_META[change_type]
    evidence = {
        "reason": reason,
        "previous": _snapshot_payload(previous),
        "current": _snapshot_payload(current),
        "asset": _asset_payload(asset),
    }
    if extra:
        evidence.update(extra)
    return ChangeRecord(
        asset_id=asset.id,
        asset_value=asset.value,
        change_type=change_type,
        severity=severity,
        reason=title,
        evidence=evidence,
    )


def detect_snapshot_changes(
    asset: Asset,
    current: AssetSnapshot,
    previous: AssetSnapshot | None,
) -> list[ChangeRecord]:
    if previous is None:
        return [
            _change(
                asset,
                "new_asset",
                "asset has no earlier snapshot",
                current=current,
            )
        ]

    changes: list[ChangeRecord] = []
    current_a = _sorted(current.a_records)
    previous_a = _sorted(previous.a_records)
    current_tech = _sorted(current.technologies)
    previous_tech = _sorted(previous.technologies)
    new_tech = sorted(set(current_tech) - set(previous_tech))
    removed_tech = sorted(set(previous_tech) - set(current_tech))

    if current.is_alive and not previous.is_alive:
        changes.append(
            _change(
                asset,
                "came_alive",
                "is_alive changed false to true",
                current=current,
                previous=previous,
            )
        )
    if previous.is_alive and not current.is_alive:
        changes.append(
            _change(
                asset,
                "went_dead",
                "is_alive changed true to false",
                current=current,
                previous=previous,
            )
        )
    if current_a != previous_a:
        changes.append(
            _change(
                asset,
                "dns_records_changed",
                "A records changed",
                current=current,
                previous=previous,
                extra={"previous_a_records": previous_a, "current_a_records": current_a},
            )
        )
    if (current.cname or "") != (previous.cname or ""):
        changes.append(
            _change(
                asset,
                "cname_changed",
                "CNAME changed",
                current=current,
                previous=previous,
            )
        )
    if current_tech != previous_tech:
        changes.append(
            _change(
                asset,
                "technology_changed",
                "technology set changed",
                current=current,
                previous=previous,
                extra={
                    "new_technologies": new_tech,
                    "removed_technologies": removed_tech,
                },
            )
        )
    if new_tech:
        changes.append(
            _change(
                asset,
                "new_technology",
                "new technologies detected",
                current=current,
                previous=previous,
                extra={"new_technologies": new_tech},
            )
        )
    if current.is_takeover_candidate != previous.is_takeover_candidate:
        changes.append(
            _change(
                asset,
                "takeover_status_changed",
                "takeover candidate flag changed",
                current=current,
                previous=previous,
            )
        )
    if current.is_takeover_candidate and not previous.is_takeover_candidate:
        changes.append(
            _change(
                asset,
                "became_takeover_candidate",
                "takeover candidate flag changed false to true",
                current=current,
                previous=previous,
            )
        )
    if (
        current.response_hash
        and previous.response_hash
        and current.response_hash != previous.response_hash
    ):
        changes.append(
            _change(
                asset,
                "content_changed",
                "response hash changed",
                current=current,
                previous=previous,
            )
        )

    return changes


async def _load_current_assets(
    session: AsyncSession,
    target_id: int,
    scan_run_id: int,
) -> list[tuple[Asset, AssetSnapshot, AssetSnapshot | None]]:
    current_rows = (
        await session.execute(
            select(Asset, AssetSnapshot)
            .join(AssetSnapshot, AssetSnapshot.asset_id == Asset.id)
            .where(Asset.target_id == target_id)
            .where(AssetSnapshot.scan_run_id == scan_run_id)
            .order_by(Asset.id.asc(), AssetSnapshot.id.desc())
        )
    ).all()

    rows: list[tuple[Asset, AssetSnapshot, AssetSnapshot | None]] = []
    seen: set[int] = set()
    for asset, current in current_rows:
        if asset.id in seen:
            continue
        seen.add(asset.id)
        previous = (
            await session.execute(
                select(AssetSnapshot)
                .where(AssetSnapshot.asset_id == asset.id)
                .where(AssetSnapshot.scan_run_id != scan_run_id)
                .order_by(AssetSnapshot.created_at.desc(), AssetSnapshot.id.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        rows.append((asset, current, previous))
    return rows


async def _load_disappeared_assets(
    session: AsyncSession,
    target_id: int,
    scan_run_id: int,
    current_asset_ids: set[int],
) -> list[tuple[Asset, AssetSnapshot]]:
    unseen_filter = Asset.id.notin_(current_asset_ids) if current_asset_ids else true()
    previous_assets = (
        await session.execute(
            select(Asset)
            .where(Asset.target_id == target_id)
            .where(unseen_filter)
            .order_by(Asset.id.asc())
        )
    ).scalars().all()

    disappeared: list[tuple[Asset, AssetSnapshot]] = []
    for asset in previous_assets:
        previous = (
            await session.execute(
                select(AssetSnapshot)
                .where(AssetSnapshot.asset_id == asset.id)
                .where(AssetSnapshot.scan_run_id != scan_run_id)
                .order_by(AssetSnapshot.created_at.desc(), AssetSnapshot.id.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        if previous is not None:
            disappeared.append((asset, previous))
    return disappeared


async def _upsert_change_finding(
    session: AsyncSession,
    target_id: int,
    scan_run_id: int,
    change: ChangeRecord,
) -> bool:
    severity, title = CHANGE_FINDING_META[change.change_type]
    finding = (
        await session.execute(
            select(Finding)
            .where(Finding.target_id == target_id)
            .where(Finding.asset_id == change.asset_id)
            .where(Finding.finding_type == change.change_type)
        )
    ).scalar_one_or_none()

    created = finding is None
    if finding is None:
        finding = Finding(
            target_id=target_id,
            asset_id=change.asset_id,
            scan_run_id=scan_run_id,
            finding_type=change.change_type,
            title=f"{title}: {change.asset_value}",
            severity=severity,
            confidence="high",
            asset_value=change.asset_value,
            is_new=True,
        )
    else:
        finding.updated_at = _now_utc()
        finding.scan_run_id = scan_run_id
        finding.status = "open"
        finding.is_new = False

    finding.title = f"{title}: {change.asset_value}"
    finding.description = (
        f"Deterministic change detection observed {change.change_type.replace('_', ' ')} "
        f"for {change.asset_value}."
    )
    finding.severity = severity
    finding.confidence = "high"
    finding.asset_value = change.asset_value
    finding.evidence = change.evidence
    finding.reproduction_steps = [
        "Review the previous and current snapshot values in the evidence.",
        "Confirm whether the infrastructure or application change was expected.",
    ]
    session.add(finding)
    return created


async def _refresh_counts(
    session: AsyncSession,
    target_id: int,
    scan_run_id: int,
    *,
    new_assets: int,
    changed_assets: int,
    disappeared_assets: int,
) -> None:
    scan_run = await session.get(ScanRun, scan_run_id)
    if scan_run is not None:
        scan_run.assets_new = new_assets
        scan_run.assets_changed = changed_assets
        scan_run.assets_gone = disappeared_assets

    target = await session.get(Target, target_id)
    if target is not None:
        finding_count = await session.scalar(
            select(func.count(Finding.id)).where(Finding.target_id == target_id)
        )
        open_finding_count = await session.scalar(
            select(func.count(Finding.id))
            .where(Finding.target_id == target_id)
            .where(Finding.status == "open")
        )
        target.finding_count = int(finding_count or 0)
        target.open_finding_count = int(open_finding_count or 0)


async def detect_all_changes(target_id: int, scan_run_id: int) -> dict[str, Any]:
    try:
        async with async_session() as session:
            current_rows = await _load_current_assets(session, target_id, scan_run_id)
            current_asset_ids = {asset.id for asset, _, _ in current_rows}

            changes: list[ChangeRecord] = []
            changed_asset_ids: set[int] = set()
            new_asset_ids: set[int] = set()

            for asset, current, previous in current_rows:
                asset_changes = detect_snapshot_changes(asset, current, previous)
                if previous is None:
                    new_asset_ids.add(asset.id)
                elif asset_changes:
                    changed_asset_ids.add(asset.id)
                changes.extend(asset_changes)

            disappeared_rows = await _load_disappeared_assets(
                session,
                target_id,
                scan_run_id,
                current_asset_ids,
            )
            disappeared_asset_ids: set[int] = set()
            for asset, previous in disappeared_rows:
                disappeared_asset_ids.add(asset.id)
                changes.append(
                    _change(
                        asset,
                        "disappeared_asset",
                        "asset had a previous snapshot but no current scan snapshot",
                        previous=previous,
                    )
                )

            created_findings = 0
            for change in changes:
                if await _upsert_change_finding(session, target_id, scan_run_id, change):
                    created_findings += 1

            await _refresh_counts(
                session,
                target_id,
                scan_run_id,
                new_assets=len(new_asset_ids),
                changed_assets=len(changed_asset_ids),
                disappeared_assets=len(disappeared_asset_ids),
            )
            await session.commit()

        by_type: dict[str, int] = {}
        for change in changes:
            by_type[change.change_type] = by_type.get(change.change_type, 0) + 1

        summary = {
            "target_id": target_id,
            "scan_run_id": scan_run_id,
            "changes_detected": len(changes),
            "assets_new": len(new_asset_ids),
            "assets_changed": len(changed_asset_ids),
            "assets_disappeared": len(disappeared_asset_ids),
            "findings_created": created_findings,
            "change_counts": dict(sorted(by_type.items())),
            "changes": [change.as_dict() for change in changes],
        }
        log.info(
            "change_detection_complete",
            **{key: value for key, value in summary.items() if key != "changes"},
        )
        return summary
    except SQLAlchemyError as exc:
        error = f"{type(exc).__name__}: {exc}"
        log.error(
            "change_detection_failed",
            target_id=target_id,
            scan_run_id=scan_run_id,
            error=error,
            exc_info=True,
        )
        return {
            "target_id": target_id,
            "scan_run_id": scan_run_id,
            "changes_detected": 0,
            "assets_new": 0,
            "assets_changed": 0,
            "assets_disappeared": 0,
            "findings_created": 0,
            "change_counts": {},
            "changes": [],
            "error": error,
        }
