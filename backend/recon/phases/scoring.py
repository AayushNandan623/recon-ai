from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from db.models import Asset
from db.session import async_session
from recon.checkpoint import set_phase_status

log = structlog.get_logger()
VULNERABLE_TECHNOLOGY_MARKERS = ("old wordpress", "outdated wordpress")


@dataclass(frozen=True)
class ScoreReason:
    reason: str
    points: int


@dataclass(frozen=True)
class ScoreResult:
    score: int
    priority: str
    reasons: list[ScoreReason]

    def as_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "priority": self.priority,
            "reasons": [asdict(reason) for reason in self.reasons],
        }


def _priority(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    if score > 0:
        return "low"
    return "informational"


def _status(asset: Asset) -> int | None:
    return asset.https_status if asset.https_status is not None else asset.http_status


def _source_count(asset: Asset) -> int:
    return max(int(asset.source_count or 0), len(asset.sources or []))


def score_asset(asset: Asset) -> ScoreResult:
    tags = set(asset.tags or [])
    reasons: list[ScoreReason] = []

    def add(reason: str, points: int) -> None:
        reasons.append(ScoreReason(reason, points))

    if asset.is_takeover_candidate:
        add("takeover candidate", 50)
    if tags.intersection({"admin", "auth"}):
        add("admin or authentication surface", 30)
    if tags.intersection({"staging", "dev", "legacy"}):
        add("non-production or legacy environment", 20)
    if asset.is_new:
        add("newly discovered asset", 15)
    if _source_count(asset) >= 3:
        add("confirmed by at least three sources", 15)
    if asset.has_login_panel or asset.has_admin_panel:
        add("login or admin panel detected", 10)
    if (asset.cloud_provider or "").lower() in {"aws", "azure"}:
        add("AWS or Azure infrastructure", 10)
    technologies = " ".join(str(value) for value in (asset.technologies or [])).lower()
    if any(marker in technologies for marker in VULNERABLE_TECHNOLOGY_MARKERS):
        add("known vulnerable software detected", 10)
    status = _status(asset)
    if status == 200 and asset.is_alive:
        add("live HTTP 200 service", 5)
    if asset.cname:
        add("CNAME-backed asset", 5)
    if status in {301, 302} and not (asset.http_title or asset.https_title):
        add("redirect without an interesting title", -5)
    if not asset.is_alive:
        add("asset is not alive", -20)
    if status == 404 and not asset.cname:
        add("404 response without CNAME", -10)
    score = max(0, min(100, sum(reason.points for reason in reasons)))
    return ScoreResult(score, _priority(score), reasons)


def _compute_score(asset: Asset) -> int:
    return score_asset(asset).score


async def run_scoring_phase(
    target_id: int,
    scan_run_id: int,
    root_domains: list[str] | None = None,
    artifacts_dir: str | None = None,
) -> dict[str, Any]:
    await set_phase_status(scan_run_id, "scoring", "running")
    try:
        async with async_session() as session:
            assets = (
                (
                    await session.execute(
                        select(Asset)
                        .where(Asset.target_id == target_id)
                        .order_by(Asset.id.asc())
                    )
                )
                .scalars()
                .all()
            )
            results: list[tuple[Asset, ScoreResult]] = []
            for asset in assets:
                result = score_asset(asset)
                asset.interest_score = result.score
                results.append((asset, result))
            await session.commit()
        priority_counts: dict[str, int] = {}
        for _, result in results:
            priority_counts[result.priority] = (
                priority_counts.get(result.priority, 0) + 1
            )
        top_assets = [
            {"asset_id": asset.id, "asset_value": asset.value, **result.as_dict()}
            for asset, result in sorted(
                results,
                key=lambda item: (-item[1].score, item[0].value),
            )[:25]
        ]
        summary = {
            "assets_scored": len(results),
            "priority_counts": dict(sorted(priority_counts.items())),
            "high_interest": sum(result.score >= 60 for _, result in results),
            "top_assets": top_assets,
        }
        await set_phase_status(
            scan_run_id,
            "scoring",
            "complete",
            items_processed=len(results),
            items_total=len(results),
            result_summary=summary,
        )
        log.info(
            "scoring_phase_complete",
            target_id=target_id,
            scan_run_id=scan_run_id,
            **summary,
        )
        return summary
    except SQLAlchemyError as exc:
        error = f"{type(exc).__name__}: {exc}"
        summary = {"assets_scored": 0, "error": error}
        await set_phase_status(
            scan_run_id,
            "scoring",
            "failed",
            result_summary=summary,
            error_message=error,
        )
        log.error(
            "scoring_phase_failed",
            target_id=target_id,
            scan_run_id=scan_run_id,
            error=error,
            exc_info=True,
        )
        return summary
