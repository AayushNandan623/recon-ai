from __future__ import annotations

import re
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from db.models import Asset
from db.session import async_session
from recon.checkpoint import set_phase_status

log = structlog.get_logger()

TAG_PATTERNS: dict[str, tuple[str, ...]] = {
    "admin": ("admin", "administrator", "panel", "dashboard"),
    "staging": ("staging", "stage", "stg", "uat", "qa"),
    "dev": ("dev", "development", "sandbox", "local"),
    "api": ("api", "rest", "graphql", "gql", "rpc"),
    "auth": ("auth", "login", "signin", "sso", "oauth", "idp"),
    "legacy": ("backup", "bkp", "old", "legacy", "archive"),
    "test": ("test", "testing", "demo", "poc", "proof"),
    "internal": ("internal", "intranet", "corp", "vpn"),
}
CMS_TECHNOLOGIES = {"wordpress", "drupal", "joomla"}
TOKEN_RE = re.compile(r"[a-z0-9]+")


def _matches(text: str, patterns: tuple[str, ...]) -> bool:
    tokens = set(TOKEN_RE.findall(text.lower()))
    return any(pattern in tokens for pattern in patterns)


def compute_asset_tags(asset: Asset) -> list[str]:
    searchable = f"{asset.value or ''} {asset.http_title or ''}"
    tags = {
        tag for tag, patterns in TAG_PATTERNS.items() if _matches(searchable, patterns)
    }
    if asset.is_takeover_candidate:
        tags.add("takeover")
    if (asset.cloud_provider or "").lower() == "aws" and "s3" in (
        asset.cname or ""
    ).lower():
        tags.add("storage")
    technologies = {str(value).lower() for value in (asset.technologies or [])}
    if any(
        cms in technology for cms in CMS_TECHNOLOGIES for technology in technologies
    ):
        tags.add("cms")
    return sorted(tags)


def _compute_tags(asset: Asset) -> list[str]:
    return compute_asset_tags(asset)


async def run_tagging_phase(
    target_id: int,
    scan_run_id: int,
    root_domains: list[str] | None = None,
    artifacts_dir: str | None = None,
) -> dict[str, Any]:
    await set_phase_status(scan_run_id, "tagging", "running")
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
            tagged = changed = 0
            tag_counts: dict[str, int] = {}
            for asset in assets:
                tags = compute_asset_tags(asset)
                tagged += bool(tags)
                changed += list(asset.tags or []) != tags
                asset.tags = tags
                for tag in tags:
                    tag_counts[tag] = tag_counts.get(tag, 0) + 1
            await session.commit()
        summary = {
            "assets_processed": len(assets),
            "assets_tagged": tagged,
            "assets_changed": changed,
            "tag_counts": dict(sorted(tag_counts.items())),
        }
        await set_phase_status(
            scan_run_id,
            "tagging",
            "complete",
            items_processed=len(assets),
            items_total=len(assets),
            result_summary=summary,
        )
        log.info(
            "tagging_phase_complete",
            target_id=target_id,
            scan_run_id=scan_run_id,
            **summary,
        )
        return summary
    except SQLAlchemyError as exc:
        error = f"{type(exc).__name__}: {exc}"
        summary = {"assets_processed": 0, "assets_tagged": 0, "error": error}
        await set_phase_status(
            scan_run_id,
            "tagging",
            "failed",
            result_summary=summary,
            error_message=error,
        )
        log.error(
            "tagging_phase_failed",
            target_id=target_id,
            scan_run_id=scan_run_id,
            error=error,
            exc_info=True,
        )
        return summary
