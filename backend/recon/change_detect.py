from sqlalchemy import select

from db.models import Asset, AssetSnapshot, Finding
from db.session import async_session

CHANGE_FINDING_TYPES = {
    "became_takeover_candidate": ("critical", "Subdomain became takeover candidate"),
    "cname_changed": ("medium", "CNAME record changed"),
    "alive_status_changed": ("low", "Subdomain alive status changed"),
    "cloud_provider_changed": ("medium", "Cloud provider changed"),
    "content_changed": ("low", "Response content changed"),
}


async def _previous_snapshot(asset_id: int, current_scan_id: int) -> AssetSnapshot | None:
    async with async_session() as session:
        return (
            await session.execute(
                select(AssetSnapshot)
                .where(AssetSnapshot.asset_id == asset_id)
                .where(AssetSnapshot.scan_run_id != current_scan_id)
                .order_by(AssetSnapshot.created_at.desc())
            )
        ).scalars().first()


def _changes(current: AssetSnapshot, previous: AssetSnapshot | None) -> list[str]:
    if not previous:
        return []
    changes = []
    if current.cname != previous.cname and (current.cname or previous.cname):
        changes.append("cname_changed")
    if current.is_alive != previous.is_alive:
        changes.append("alive_status_changed")
    if current.cloud_provider != previous.cloud_provider and previous.cloud_provider:
        changes.append("cloud_provider_changed")
    if current.is_takeover_candidate and not previous.is_takeover_candidate:
        changes.append("became_takeover_candidate")
    if (
        current.response_hash
        and previous.response_hash
        and current.response_hash != previous.response_hash
    ):
        changes.append("content_changed")
    return changes


async def detect_all_changes(target_id: int, scan_run_id: int) -> int:
    created = 0
    async with async_session() as session:
        assets = (
            await session.execute(select(Asset).where(Asset.target_id == target_id))
        ).scalars().all()
        snapshots = (
            await session.execute(
                select(AssetSnapshot).where(AssetSnapshot.scan_run_id == scan_run_id)
            )
        ).scalars().all()
        snapshot_by_asset = {snapshot.asset_id: snapshot for snapshot in snapshots}

    for asset in assets:
        current = snapshot_by_asset.get(asset.id)
        if not current:
            continue
        previous = await _previous_snapshot(asset.id, scan_run_id)
        for change_type in _changes(current, previous):
            severity, title = CHANGE_FINDING_TYPES[change_type]
            async with async_session() as session:
                existing = (
                    await session.execute(
                        select(Finding)
                        .where(Finding.target_id == target_id)
                        .where(Finding.asset_id == asset.id)
                        .where(Finding.finding_type == change_type)
                    )
                ).scalar_one_or_none()
                evidence = {"previous_scan_id": previous.scan_run_id if previous else None}
                if existing:
                    existing.scan_run_id = scan_run_id
                    existing.evidence = evidence
                    existing.is_new = True
                else:
                    session.add(
                        Finding(
                            target_id=target_id,
                            asset_id=asset.id,
                            scan_run_id=scan_run_id,
                            finding_type=change_type,
                            title=title,
                            severity=severity,
                            confidence="medium",
                            asset_value=asset.value,
                            evidence=evidence,
                        )
                    )
                    created += 1
                await session.commit()
    return created
