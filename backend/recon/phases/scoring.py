from sqlalchemy import select

from db.models import Asset
from db.session import async_session
from recon.progress import phase_done, phase_started


def _compute_score(asset: Asset) -> int:
    score = 0
    if asset.is_takeover_candidate:
        score += 50
    haystack = f"{asset.value} {asset.http_title} {asset.https_title}".lower()
    if any(word in haystack for word in ["admin", "portal", "dashboard"]):
        score += 30
    if any(word in haystack for word in ["staging", "stage", "stg", "dev", "sandbox"]):
        score += 20
    if asset.is_new:
        score += 15
    source_count = len(asset.sources or [])
    if source_count >= 4:
        score += 15
    elif source_count >= 2:
        score += 8
    if asset.cloud_provider and asset.cname and asset.cloud_provider not in asset.cname:
        score += 10
    if asset.http_status == 200 and not asset.value.startswith("www."):
        score += 5
    if not asset.is_alive:
        score -= 20
    return max(0, min(score, 100))


async def run_scoring_phase(target_id: int, scan_run_id: int, artifacts_dir: str) -> dict:
    await phase_started(scan_run_id, "scoring")
    async with async_session() as session:
        assets = (
            await session.execute(select(Asset).where(Asset.target_id == target_id))
        ).scalars().all()
        for asset in assets:
            asset.interest_score = _compute_score(asset)
        await session.commit()
    result = {"scored": len(assets)}
    await phase_done(scan_run_id, "scoring", result)
    return result
