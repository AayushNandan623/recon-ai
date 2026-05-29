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

UNUSUAL_TECH_WEIGHTS = {
    "jenkins": 15,
    "grafana": 12,
    "kibana": 12,
    "prometheus": 10,
    "swagger": 8,
    "openapi": 8,
    "graphql": 10,
    "wordpress": 8,
    "drupal": 8,
    "joomla": 8,
    "phpmyadmin": 18,
    "redis": 16,
    "mongodb": 16,
    "postgres": 14,
    "mysql": 14,
    "elasticsearch": 14,
}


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


def _add(reasons: list[ScoreReason], reason: str, points: int) -> None:
    if points:
        reasons.append(ScoreReason(reason=reason, points=points))


def _status(asset: Asset) -> int | None:
    return asset.https_status if asset.https_status is not None else asset.http_status


def _source_count(asset: Asset) -> int:
    return max(int(asset.source_count or 0), len(asset.sources or []))


def _technology_matches(asset: Asset) -> list[tuple[str, int]]:
    haystack = " ".join(
        [
            *(asset.technologies or []),
            asset.http_server or "",
            asset.http_title or "",
            asset.https_title or "",
        ]
    ).lower()
    matches = [
        (technology, weight)
        for technology, weight in UNUSUAL_TECH_WEIGHTS.items()
        if technology in haystack
    ]
    return sorted(matches, key=lambda item: (-item[1], item[0]))


def score_asset(asset: Asset) -> ScoreResult:
    tags = set(asset.tags or [])
    reasons: list[ScoreReason] = []

    if asset.is_takeover_candidate:
        points = {"high": 50, "medium": 40, "low": 25}.get(
            (asset.takeover_confidence or "").lower(),
            35,
        )
        _add(reasons, "takeover candidate", points)

    if asset.has_admin_panel or "admin" in tags:
        _add(reasons, "admin surface", 24)
    if "dashboard" in tags:
        _add(reasons, "dashboard surface", 18)
    if asset.has_login_panel or "login" in tags or "auth" in tags:
        _add(reasons, "authentication surface", 18)
    if "api" in tags:
        _add(reasons, "API surface", 10)
    if "graphql" in tags:
        _add(reasons, "GraphQL surface", 14)

    environment_tags = sorted(tags.intersection({"staging", "dev", "test"}))
    if environment_tags:
        _add(reasons, f"non-production environment: {', '.join(environment_tags)}", 18)
    if "internal" in tags:
        _add(reasons, "internal system exposed in inventory", 16)
    if "cloud" in tags or asset.cloud_provider:
        _add(reasons, "cloud-hosted asset", 8)
    if "storage" in tags:
        _add(reasons, "storage asset", 14)
    if "cdn" in tags or asset.cdn:
        _add(reasons, "CDN edge asset", 4)

    for technology, points in _technology_matches(asset)[:3]:
        _add(reasons, f"unusual or sensitive technology: {technology}", points)

    if asset.is_new:
        _add(reasons, "newly discovered asset", 10)

    source_count = _source_count(asset)
    if source_count >= 4:
        _add(reasons, "confirmed by four or more sources", 8)
    elif source_count >= 2:
        _add(reasons, "confirmed by multiple sources", 4)

    if asset.cname:
        _add(reasons, "CNAME-backed asset", 5)

    status = _status(asset)
    if asset.is_alive or (status is not None and 200 <= status < 400):
        _add(reasons, "live service", 6)
    if status is not None and 500 <= status < 600:
        _add(reasons, "server error response", 5)
    if status in {401, 403}:
        _add(reasons, "protected endpoint", 4)

    if not asset.is_alive and not asset.dns_resolves:
        _add(reasons, "not currently alive or resolving", -18)
    elif status == 404 and not asset.cname:
        _add(reasons, "plain not-found response", -8)

    score = max(0, min(100, sum(reason.points for reason in reasons)))
    return ScoreResult(score=score, priority=_priority(score), reasons=reasons)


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
                await session.execute(
                    select(Asset)
                    .where(Asset.target_id == target_id)
                    .order_by(Asset.id.asc())
                )
            ).scalars().all()

            results: list[tuple[Asset, ScoreResult]] = []
            for asset in assets:
                result = score_asset(asset)
                asset.interest_score = result.score
                results.append((asset, result))

            await session.commit()

        priority_counts: dict[str, int] = {}
        for _, result in results:
            priority_counts[result.priority] = priority_counts.get(result.priority, 0) + 1

        top_assets = [
            {
                "asset_id": asset.id,
                "asset_value": asset.value,
                **result.as_dict(),
            }
            for asset, result in sorted(
                results,
                key=lambda item: (-item[1].score, item[0].value),
            )[:25]
        ]

        summary = {
            "assets_scored": len(results),
            "priority_counts": dict(sorted(priority_counts.items())),
            "high_interest": sum(1 for _, result in results if result.score >= 60),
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
