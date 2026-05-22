import asyncio

import httpx
from sqlalchemy import select

from db.models import Asset, Finding
from db.session import async_session
from recon.fingerprints import find_matching_fingerprint, load_fingerprints
from recon.progress import phase_done, phase_started


async def _fetch_for_fingerprint(subdomain: str) -> tuple[int | None, str]:
    for scheme in ["http", "https"]:
        try:
            async with httpx.AsyncClient(
                timeout=10,
                follow_redirects=False,
                verify=False,
            ) as client:
                response = await client.get(f"{scheme}://{subdomain}")
                return response.status_code, response.text[:2000]
        except Exception:
            continue
    return None, ""


async def _upsert_takeover_finding(session, asset: Asset, candidate: dict, scan_run_id: int, target_id: int) -> None:
    existing = (
        await session.execute(
            select(Finding)
            .where(Finding.target_id == target_id)
            .where(Finding.asset_id == asset.id)
            .where(Finding.finding_type == "takeover_candidate")
        )
    ).scalar_one_or_none()
    evidence = {
        "service": candidate["service"],
        "confidence": candidate["confidence"],
        "cname": asset.cname,
        "http_status": candidate["http_status"],
        "body_matched": candidate["body_matched"],
        "body_excerpt": candidate["body_excerpt"],
    }
    if existing:
        existing.scan_run_id = scan_run_id
        existing.severity = "critical" if candidate["confidence"] == "high" else "high"
        existing.confidence = candidate["confidence"]
        existing.evidence = evidence
        existing.is_new = False
    else:
        session.add(
            Finding(
                target_id=target_id,
                asset_id=asset.id,
                scan_run_id=scan_run_id,
                finding_type="takeover_candidate",
                title=f"Possible {candidate['service']} subdomain takeover",
                description="CNAME and service fingerprint indicate a dangling service.",
                severity="critical" if candidate["confidence"] == "high" else "high",
                confidence=candidate["confidence"],
                asset_value=asset.value,
                evidence=evidence,
                reproduction_steps=[
                    f"Resolve CNAME for {asset.value}",
                    "Review HTTP response for passive service fingerprint evidence",
                ],
            )
        )


async def run_takeover_phase(target_id: int, scan_run_id: int, artifacts_dir: str) -> dict:
    await phase_started(scan_run_id, "takeover")
    load_fingerprints()
    async with async_session() as session:
        assets = (
            await session.execute(
                select(Asset)
                .where(Asset.target_id == target_id)
                .where(Asset.cname != "")
            )
        ).scalars().all()

    semaphore = asyncio.Semaphore(20)

    async def check_one(asset: Asset) -> tuple[int, dict] | None:
        async with semaphore:
            fingerprint = find_matching_fingerprint(asset.cname)
            if not fingerprint:
                return None
            http_status, body = await _fetch_for_fingerprint(asset.value)
            fingerprint_text = fingerprint.get("fingerprint") or ""
            body_matched = bool(fingerprint_text and fingerprint_text.lower() in body.lower())
            if body_matched:
                confidence = "high"
            elif http_status is None or http_status >= 400:
                confidence = "medium"
            else:
                return None
            return asset.id, {
                "service": fingerprint.get("service", "unknown"),
                "confidence": confidence,
                "http_status": http_status,
                "body_matched": body_matched,
                "body_excerpt": body[:500],
            }

    checked = await asyncio.gather(*[check_one(asset) for asset in assets], return_exceptions=True)
    candidates = [item for item in checked if isinstance(item, tuple)]

    async with async_session() as session:
        for asset_id, candidate in candidates:
            asset = await session.get(Asset, asset_id)
            if not asset:
                continue
            asset.is_takeover_candidate = True
            asset.takeover_service = candidate["service"]
            asset.takeover_confidence = candidate["confidence"]
            asset.takeover_evidence = candidate["body_excerpt"]
            await _upsert_takeover_finding(session, asset, candidate, scan_run_id, target_id)
        await session.commit()

    result = {"checked": len(assets), "candidates_found": len(candidates)}
    await phase_done(scan_run_id, "takeover", result)
    return result
