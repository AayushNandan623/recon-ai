import asyncio
from datetime import datetime

import structlog
from sqlalchemy import select

from db.models import Asset
from db.session import async_session
from recon.capabilities import registry
from recon.normalizer import deduplicate_subdomains
from recon.progress import phase_done, phase_started
from recon.source_runner import run_source_safely
from recon.sources.assetfinder import run_assetfinder
from recon.sources.chaos import run_chaos
from recon.sources.crtsh import run_crtsh
from recon.sources.github import run_github_dork
from recon.sources.subfinder import run_subfinder
from recon.sources.wayback import run_wayback

log = structlog.get_logger()

SOURCES = {
    "crtsh": (run_crtsh, "source.crtsh"),
    "wayback": (run_wayback, "source.wayback"),
    "subfinder": (run_subfinder, "binary.subfinder"),
    "assetfinder": (run_assetfinder, "binary.assetfinder"),
    "chaos": (run_chaos, "source.chaos"),
    "github": (run_github_dork, "source.github"),
}


async def _upsert_assets(
    subdomains: list[str],
    source_map: dict[str, list[str]],
    target_id: int,
    scan_run_id: int,
) -> tuple[int, int]:
    now = datetime.utcnow()
    new_count = 0
    updated_count = 0
    async with async_session() as session:
        for subdomain in subdomains:
            asset = (
                await session.execute(
                    select(Asset)
                    .where(Asset.target_id == target_id)
                    .where(Asset.asset_type == "subdomain")
                    .where(Asset.value == subdomain)
                )
            ).scalar_one_or_none()
            sources = sorted(set(source_map.get(subdomain, [])))
            if asset:
                asset.last_seen = now
                asset.last_scan_id = scan_run_id
                asset.is_alive = True
                asset.is_new = False
                asset.sources = sorted(set(asset.sources or []) | set(sources))
                asset.source_count = len(asset.sources)
                updated_count += 1
            else:
                session.add(
                    Asset(
                        target_id=target_id,
                        asset_type="subdomain",
                        value=subdomain,
                        first_seen=now,
                        last_seen=now,
                        last_scan_id=scan_run_id,
                        is_alive=True,
                        is_new=True,
                        sources=sources,
                        source_count=len(sources),
                    )
                )
                new_count += 1
        await session.commit()
    return new_count, updated_count


async def run_subdomain_phase(
    target_id: int,
    scan_run_id: int,
    root_domains: list[str],
    artifacts_dir: str,
) -> dict:
    await phase_started(scan_run_id, "subdomain")
    runnable = {
        name: fn for name, (fn, cap_name) in SOURCES.items() if registry.available(cap_name)
    }
    skipped = [name for name in SOURCES if name not in runnable]
    if not runnable:
        log.error("subdomain_no_sources_available", scan_run_id=scan_run_id)
        result = {
            "subdomains": [],
            "source_results": {},
            "sources_attempted": 0,
            "sources_succeeded": 0,
            "sources_skipped": len(skipped),
            "sources_failed": 0,
            "new_count": 0,
            "updated_count": 0,
        }
        await phase_done(scan_run_id, "subdomain", result)
        return result

    tasks = [
        run_source_safely(name, fn, domain, f"{artifacts_dir}/subdomain", scan_run_id)
        for domain in root_domains
        for name, fn in runnable.items()
    ]
    results = await asyncio.gather(*tasks)

    source_results: dict[str, list[str]] = {}
    raw_source_map: dict[str, list[str]] = {}
    for source_name, values in results:
        source_results.setdefault(source_name, []).extend(values)
        for value in values:
            raw_source_map.setdefault(value.lower().strip().rstrip(".").lstrip("*."), []).append(
                source_name
            )

    deduped = deduplicate_subdomains(
        [value for values in source_results.values() for value in values],
        root_domains,
    )
    source_map = {sub: sorted(set(raw_source_map.get(sub, []))) for sub in deduped}
    new_count, updated_count = await _upsert_assets(
        deduped, source_map, target_id, scan_run_id
    )
    sources_succeeded = sum(1 for values in source_results.values() if values)
    sources_failed = sum(1 for values in source_results.values() if not values)
    result = {
        "subdomains": deduped,
        "source_results": {name: len(values) for name, values in source_results.items()},
        "sources_attempted": len(runnable),
        "sources_succeeded": sources_succeeded,
        "sources_skipped": len(skipped),
        "sources_failed": sources_failed,
        "new_count": new_count,
        "updated_count": updated_count,
    }
    log.info("subdomain_phase_complete", scan_run_id=scan_run_id, **result)
    await phase_done(scan_run_id, "subdomain", result)
    return result
