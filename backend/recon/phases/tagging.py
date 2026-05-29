from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from db.models import Asset
from db.session import async_session
from recon.checkpoint import set_phase_status

log = structlog.get_logger()

REQUESTED_TAGS = {
    "admin",
    "login",
    "auth",
    "dashboard",
    "api",
    "graphql",
    "staging",
    "dev",
    "test",
    "internal",
    "cloud",
    "storage",
    "cdn",
}

TAG_PATTERNS: dict[str, tuple[str, ...]] = {
    "admin": (
        "admin",
        "administrator",
        "controlpanel",
        "control-panel",
        "cpanel",
        "manage",
        "manager",
        "management",
    ),
    "login": ("login", "log-in", "signin", "sign-in", "signon", "account"),
    "auth": (
        "auth",
        "authenticate",
        "authentication",
        "sso",
        "oauth",
        "oidc",
        "saml",
        "idp",
        "identity",
        "iam",
        "okta",
    ),
    "dashboard": (
        "dashboard",
        "console",
        "portal",
        "panel",
        "grafana",
        "kibana",
        "monitor",
        "metrics",
    ),
    "api": ("api", "rest", "gateway", "endpoint", "swagger", "openapi", "rpc"),
    "graphql": ("graphql", "graph-ql", "graphiql", "apollo", "gql"),
    "staging": ("staging", "stage", "stg", "uat", "preprod", "pre-prod", "pre_prod"),
    "dev": ("dev", "develop", "development", "sandbox", "local", "devenv"),
    "test": ("test", "testing", "tst", "qa", "demo", "poc", "trial"),
    "internal": (
        "internal",
        "intranet",
        "corp",
        "corporate",
        "private",
        "vpn",
        "intra",
        "employee",
    ),
    "storage": (
        "s3",
        "bucket",
        "blob",
        "storage",
        "static",
        "assets",
        "media",
        "files",
        "upload",
        "backup",
    ),
    "cdn": ("cdn", "akamai", "cloudfront", "fastly", "cloudflare", "edgekey", "edgesuite"),
}

CLOUD_HINTS = (
    "amazonaws",
    "aws",
    "azure",
    "windows.net",
    "trafficmanager.net",
    "cloudapp.net",
    "googleusercontent",
    "googleapis",
    "appspot",
    "gcp",
    "herokuapp",
    "netlify",
    "vercel",
    "digitaloceanspaces",
)

TOKEN_RE = re.compile(r"[a-z0-9]+")


def _tokens(*values: str | Iterable[str] | None) -> set[str]:
    text_parts: list[str] = []
    for value in values:
        if value is None:
            continue
        if isinstance(value, str):
            text_parts.append(value)
        else:
            text_parts.extend(str(item) for item in value if item)
    return set(TOKEN_RE.findall(" ".join(text_parts).lower()))


def _text(*values: str | Iterable[str] | None) -> str:
    text_parts: list[str] = []
    for value in values:
        if value is None:
            continue
        if isinstance(value, str):
            text_parts.append(value)
        else:
            text_parts.extend(str(item) for item in value if item)
    return " ".join(text_parts).lower()


def _matches_pattern(tag: str, token_set: set[str], combined_text: str) -> bool:
    for pattern in TAG_PATTERNS[tag]:
        pattern_tokens = TOKEN_RE.findall(pattern.lower())
        if len(pattern_tokens) == 1 and pattern_tokens[0] in token_set:
            return True
        if pattern.lower() in combined_text:
            return True
    return False


def compute_asset_tags(asset: Asset) -> list[str]:
    combined_text = _text(
        asset.value,
        asset.http_title,
        asset.https_title,
        asset.http_server,
        asset.technologies,
        asset.cname,
        asset.cname_chain,
        asset.cloud_provider,
        asset.cdn,
    )
    token_set = _tokens(combined_text)

    tags = {
        tag
        for tag in REQUESTED_TAGS
        if tag in TAG_PATTERNS and _matches_pattern(tag, token_set, combined_text)
    }

    if asset.has_admin_panel:
        tags.add("admin")
        tags.add("dashboard")
    if asset.has_login_panel:
        tags.add("login")
        tags.add("auth")
    if asset.cloud_provider or any(hint in combined_text for hint in CLOUD_HINTS):
        tags.add("cloud")
    if asset.cdn or _matches_pattern("cdn", token_set, combined_text):
        tags.add("cdn")
    if "graphql" in tags:
        tags.add("api")
    if "login" in tags:
        tags.add("auth")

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
                await session.execute(
                    select(Asset)
                    .where(Asset.target_id == target_id)
                    .order_by(Asset.id.asc())
                )
            ).scalars().all()

            tagged = 0
            changed = 0
            tag_counts: dict[str, int] = {}
            for asset in assets:
                tags = compute_asset_tags(asset)
                if tags:
                    tagged += 1
                if list(asset.tags or []) != tags:
                    changed += 1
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
