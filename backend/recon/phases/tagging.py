from sqlalchemy import select

from db.models import Asset
from db.session import async_session
from recon.normalizer import infer_tags
from recon.progress import phase_done, phase_started


async def run_tagging_phase(target_id: int, scan_run_id: int, artifacts_dir: str) -> dict:
    await phase_started(scan_run_id, "tagging")
    async with async_session() as session:
        assets = (
            await session.execute(select(Asset).where(Asset.target_id == target_id))
        ).scalars().all()
        for asset in assets:
            asset.tags = infer_tags(asset)
        await session.commit()
    result = {"tagged": len(assets)}
    await phase_done(scan_run_id, "tagging", result)
    return result
