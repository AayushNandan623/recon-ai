from __future__ import annotations

import asyncio
import json
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import structlog
from sqlalchemy import select

from db.models import Asset, ScanRun, Target
from db.session import async_session
from recon.capabilities import registry
from recon.checkpoint import set_phase_status
from recon.normalizer import NormalizedAsset, normalize_subdomain_assets
from recon.source_runner import SourceFn, SourceResult, run_source_safely
from recon.sources.assetfinder import run_assetfinder
from recon.sources.crtsh import run_crtsh
from recon.sources.subfinder import run_subfinder
from recon.sources.wayback import run_wayback

log = structlog.get_logger()

SOURCES: dict[str, tuple[SourceFn, str | None]] = {
    "crtsh": (run_crtsh, None),
    "wayback": (run_wayback, None),
    "subfinder": (run_subfinder, "binary.subfinder"),
    "assetfinder": (run_assetfinder, "binary.assetfinder"),
}
BATCH_SIZE = 500


def _now_utc() -> datetime:
    return datetime.now(UTC)


def _capability_available(capability_name: str | None) -> bool:
    if capability_name is None:
        return True
    capability = registry.get(capability_name)
    return capability.available if capability else False


def _phase_artifacts_dir(artifacts_dir: str) -> str:
    path = Path(artifacts_dir)
    if path.name == "subdomain":
        return str(path)
    return str(path / "subdomain")


def _batches(values: list[str], size: int = BATCH_SIZE) -> list[list[str]]:
    return [values[index : index + size] for index in range(0, len(values), size)]


async def _upsert_assets(
    assets: list[NormalizedAsset],
    target_id: int,
    scan_run_id: int,
) -> tuple[int, int]:
    """
    Upsert discovered subdomains into assets.

    Existing source attribution is merged and never shrunk. This intentionally
    uses ORM reads/updates instead of Postgres array SQL so the behavior stays
    easy to reason about during the first ingestion phase.
    """
    new_count = 0
    updated_count = 0
    now = _now_utc()
    assets_by_value = {asset.value: asset for asset in assets}

    for batch in _batches(list(assets_by_value)):
        async with async_session() as session:
            existing_assets = (
                await session.execute(
                    select(Asset)
                    .where(Asset.target_id == target_id)
                    .where(Asset.asset_type == "subdomain")
                    .where(Asset.value.in_(batch))
                )
            ).scalars().all()
            existing_by_value = {asset.value: asset for asset in existing_assets}

            for subdomain in batch:
                normalized_asset = assets_by_value[subdomain]
                sources = normalized_asset.sources
                existing = existing_by_value.get(normalized_asset.value)
                if existing:
                    merged_sources = sorted(set(existing.sources or []) | set(sources))
                    existing.last_seen = now
                    existing.last_scan_id = scan_run_id
                    existing.is_new = False
                    existing.sources = merged_sources
                    existing.source_count = len(merged_sources)
                    updated_count += 1
                    continue

                session.add(
                    Asset(
                        target_id=target_id,
                        asset_type=normalized_asset.asset_type,
                        value=normalized_asset.value,
                        first_seen=now,
                        last_seen=now,
                        last_scan_id=scan_run_id,
                        is_new=True,
                        is_alive=False,
                        sources=sources,
                        source_count=len(sources),
                    )
                )
                new_count += 1

            await session.commit()

    return new_count, updated_count


def _write_normalized_artifact(
    artifacts_dir: str,
    assets: list[NormalizedAsset],
) -> str | None:
    path = Path(artifacts_dir) / "subdomains.normalized.jsonl"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "\n".join(json.dumps(asset.as_dict(), sort_keys=True) for asset in assets)
            + ("\n" if assets else ""),
            encoding="utf-8",
        )
    except Exception as exc:
        log.warning(
            "subdomain_normalized_artifact_write_failed",
            path=str(path),
            error=str(exc),
            error_type=type(exc).__name__,
        )
        return None
    return str(path)


async def _update_scan_counts(
    target_id: int,
    scan_run_id: int,
    *,
    subdomains_found: int,
    assets_new: int,
    assets_changed: int,
) -> None:
    async with async_session() as session:
        scan_run = await session.get(ScanRun, scan_run_id)
        if scan_run:
            scan_run.subdomains_found = subdomains_found
            scan_run.assets_new = assets_new
            scan_run.assets_changed = assets_changed

        target = await session.get(Target, target_id)
        if target:
            asset_count = (
                await session.execute(
                    select(Asset.id)
                    .where(Asset.target_id == target_id)
                    .where(Asset.asset_type == "subdomain")
                )
            ).all()
            target.asset_count = len(asset_count)

        await session.commit()


def _summarize_results(results: list[SourceResult], skipped: list[str]) -> dict[str, Any]:
    per_source: dict[str, int] = defaultdict(int)
    per_source_domains: dict[str, dict[str, int]] = defaultdict(dict)
    for result in results:
        count = len(result.subdomains)
        per_source[result.source] += count
        per_source_domains[result.source][result.domain] = count

    failed = [result for result in results if not result.ok]
    timed_out = [result for result in results if result.timed_out]
    return {
        "source_results": dict(sorted(per_source.items())),
        "source_domain_results": {
            key: dict(sorted(value.items()))
            for key, value in sorted(per_source_domains.items())
        },
        "sources_attempted": len(results),
        "sources_succeeded": sum(1 for result in results if result.ok),
        "sources_failed": len(failed),
        "sources_timed_out": len(timed_out),
        "sources_skipped": len(skipped),
        "skipped_sources": skipped,
    }


async def run_subdomain_phase(
    target_id: int,
    scan_run_id: int,
    root_domains: list[str],
    artifacts_dir: str,
) -> dict[str, Any]:
    """
    Discover, normalize, attribute, deduplicate, and persist subdomains.

    Partial results are kept: one failed source or domain never discards results
    from successful siblings. The phase is only marked failed when no usable
    subdomains are produced.
    """
    await set_phase_status(scan_run_id, "subdomain", "running")

    phase_artifacts_dir = _phase_artifacts_dir(artifacts_dir)
    runnable: dict[str, SourceFn] = {}
    skipped: list[str] = []
    for name, (source_fn, capability_name) in SOURCES.items():
        if _capability_available(capability_name):
            runnable[name] = source_fn
        else:
            skipped.append(name)

    if skipped:
        log.info(
            "subdomain_sources_skipped",
            skipped=skipped,
            reason="capability unavailable",
            scan_run_id=scan_run_id,
        )

    if not runnable:
        summary = {
            "count": 0,
            "new": 0,
            "updated": 0,
            "partial_success": False,
            "source_results": {},
            "sources_attempted": 0,
            "sources_succeeded": 0,
            "sources_failed": 0,
            "sources_skipped": len(skipped),
            "skipped_sources": skipped,
        }
        await set_phase_status(
            scan_run_id,
            "subdomain",
            "failed",
            items_processed=0,
            items_total=0,
            result_summary=summary,
            error_message="no subdomain sources available",
        )
        log.error("subdomain_no_sources_available", scan_run_id=scan_run_id)
        return {"subdomains": [], "source_map": {}, **summary}

    tasks = [
        run_source_safely(name, source_fn, domain, phase_artifacts_dir, scan_run_id)
        for domain in root_domains
        for name, source_fn in runnable.items()
    ]
    results = await asyncio.gather(*tasks)

    raw_by_source: dict[str, list[str]] = defaultdict(list)
    for result in results:
        raw_by_source[result.source].extend(result.subdomains)

    all_candidates = [
        candidate for candidates in raw_by_source.values() for candidate in candidates
    ]
    normalized_assets = normalize_subdomain_assets(raw_by_source, root_domains)
    subdomains = [asset.value for asset in normalized_assets]
    source_map = {asset.value: asset.sources for asset in normalized_assets}
    normalized_artifact = _write_normalized_artifact(
        phase_artifacts_dir,
        normalized_assets,
    )

    new_count = 0
    updated_count = 0
    if normalized_assets:
        new_count, updated_count = await _upsert_assets(
            normalized_assets,
            target_id,
            scan_run_id,
        )

    await _update_scan_counts(
        target_id,
        scan_run_id,
        subdomains_found=len(subdomains),
        assets_new=new_count,
        assets_changed=updated_count,
    )

    result_summary = _summarize_results(results, skipped)
    partial_success = bool(subdomains) and (
        result_summary["sources_failed"] > 0 or result_summary["sources_skipped"] > 0
    )
    summary = {
        **result_summary,
        "count": len(subdomains),
        "new": new_count,
        "updated": updated_count,
        "partial_success": partial_success,
        "normalized_artifact": normalized_artifact,
    }

    phase_status = "complete" if subdomains else "failed"
    await set_phase_status(
        scan_run_id,
        "subdomain",
        phase_status,
        items_processed=len(subdomains),
        items_total=len(all_candidates),
        result_summary=summary,
        error_message=None if subdomains else "subdomain sources returned no usable results",
    )

    log.info(
        "subdomain_phase_complete",
        target_id=target_id,
        scan_run_id=scan_run_id,
        total_unique=len(subdomains),
        new=new_count,
        updated=updated_count,
        partial_success=partial_success,
        sources_succeeded=result_summary["sources_succeeded"],
        sources_failed=result_summary["sources_failed"],
        sources_skipped=result_summary["sources_skipped"],
        per_source=result_summary["source_results"],
    )

    return {
        "subdomains": subdomains,
        "source_map": source_map,
        **summary,
    }
