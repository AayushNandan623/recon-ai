from __future__ import annotations

import asyncio
from typing import Any

import structlog
from sqlalchemy import select

from db.models import Asset, Finding, ScanRun, Target
from db.session import async_session
from intelligence.ai import (
    MAX_BATCH_FINDINGS,
    ai_available,
    finding_heuristic_score,
    generate_scan_summary,
    prioritize_assets,
    prioritize_findings_batch,
)
from recon.checkpoint import set_phase_status

log = structlog.get_logger()
ASSET_LIMIT = 50
FINDING_SCORE_THRESHOLD = 40
ASSET_SCORE_THRESHOLD = 60


def _chunks(items: list[Any], size: int) -> list[list[Any]]:
    return [items[index : index + size] for index in range(0, len(items), size)]


async def run_ai_phase(
    target_id: int,
    scan_run_id: int,
    root_domains: list[str] | None = None,
    artifacts_dir: str | None = None,
) -> dict[str, Any]:
    await set_phase_status(scan_run_id, "ai", "running")
    try:
        if not ai_available():
            raise RuntimeError("no AI provider configured")

        async with async_session() as session:
            target = await session.get(Target, target_id)
            findings = (
                (
                    await session.execute(
                        select(Finding)
                        .where(Finding.target_id == target_id)
                        .where(Finding.scan_run_id == scan_run_id)
                        .where(Finding.status == "open")
                        .order_by(Finding.id.asc())
                    )
                )
                .scalars()
                .all()
            )
            eligible_findings = [
                finding
                for finding in findings
                if finding.finding_type == "takeover_candidate"
                or finding_heuristic_score(finding) >= FINDING_SCORE_THRESHOLD
            ]
            assets = (
                (
                    await session.execute(
                        select(Asset)
                        .where(Asset.target_id == target_id)
                        .where(Asset.last_scan_id == scan_run_id)
                        .where(Asset.interest_score >= ASSET_SCORE_THRESHOLD)
                        .where(Asset.ai_priority_score.is_(None))
                        .order_by(Asset.interest_score.desc(), Asset.id.asc())
                        .limit(ASSET_LIMIT)
                    )
                )
                .scalars()
                .all()
            )
            target_name = target.name if target is not None else str(target_id)

        finding_results: list[tuple[int, dict[str, Any]]] = []
        for batch in _chunks(eligible_findings, MAX_BATCH_FINDINGS):
            priorities = await prioritize_findings_batch(
                batch, target_name, strict=True
            )
            finding_results.extend(
                (finding.id, result) for finding, result in zip(batch, priorities)
            )

        asset_priorities = await prioritize_assets(assets, target_name, strict=True)
        asset_results = [
            (asset.id, result) for asset, result in zip(assets, asset_priorities)
        ]
        scan_stats = {
            "target_name": target_name,
            "total_assets": len(assets),
            "findings_processed": len(eligible_findings),
            "high_finding_count": sum(
                finding.severity in {"critical", "high"}
                for finding in eligible_findings
            ),
            "takeover_count": sum(
                finding.finding_type == "takeover_candidate"
                for finding in eligible_findings
            ),
            "top_findings": [
                {
                    "title": finding.title,
                    "severity": finding.severity,
                    "asset": finding.asset_value,
                }
                for finding in eligible_findings[:10]
            ],
            "notable_new_assets": [
                {
                    "value": asset.value,
                    "score": asset.interest_score,
                    "tags": list(asset.tags or []),
                }
                for asset in assets
                if asset.is_new
            ][:10],
        }
        ai_summary = await generate_scan_summary(scan_stats, strict=True)

        async with async_session() as session:
            for finding_id, result in finding_results:
                finding = await session.get(Finding, finding_id)
                if finding is not None:
                    finding.ai_priority_score = result["priority_score"]
                    finding.ai_bounty_likelihood = result["bounty_likelihood"]
                    finding.ai_explanation = result["reasoning"]
                    finding.ai_suggested_action = result["suggested_action"]
            for asset_id, result in asset_results:
                asset = await session.get(Asset, asset_id)
                if asset is not None:
                    asset.ai_priority_score = result["priority_score"]
                    asset.ai_explanation = result["reasoning"]
            scan_run = await session.get(ScanRun, scan_run_id)
            if scan_run is not None:
                scan_run.ai_summary = ai_summary
            await session.commit()

        summary = {
            "findings_considered": len(findings),
            "findings_processed": len(finding_results),
            "assets_processed": len(asset_results),
            "asset_cap": ASSET_LIMIT,
            "summary_generated": True,
        }
        total = len(finding_results) + len(asset_results) + 1
        await set_phase_status(
            scan_run_id,
            "ai",
            "complete",
            items_processed=total,
            items_total=total,
            result_summary=summary,
        )
        log.info(
            "ai_phase_complete", target_id=target_id, scan_run_id=scan_run_id, **summary
        )
        return summary
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
        summary = {
            "findings_processed": 0,
            "assets_processed": 0,
            "summary_generated": False,
            "error": error,
        }
        await set_phase_status(
            scan_run_id,
            "ai",
            "failed",
            result_summary=summary,
            error_message=error,
        )
        log.error(
            "ai_phase_failed",
            target_id=target_id,
            scan_run_id=scan_run_id,
            error=error,
            exc_info=True,
        )
        return summary
