from __future__ import annotations

import asyncio
import json
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

import structlog

from recon.normalizer import deduplicate_subdomains

log = structlog.get_logger()

WAYBACK_URL = (
    "https://web.archive.org/cdx"
    "?url=*.{domain}/*&output=json&fl=original&collapse=urlkey"
)
WAYBACK_TIMEOUT_S = 30


def _artifact_file(artifacts_dir: str, domain: str) -> Path:
    safe_domain = domain.replace("*", "").replace("/", "_").replace(":", "_")
    return Path(artifacts_dir) / f"wayback_{safe_domain}.json"


def _write_artifact(path: Path, content: str) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    except Exception as exc:
        log.warning(
            "artifact_write_failed",
            path=str(path),
            error=str(exc),
            error_type=type(exc).__name__,
        )


def _fetch_wayback(domain: str, timeout: int) -> str:
    request = Request(
        WAYBACK_URL.format(domain=domain),
        headers={"User-Agent": "ReconAI/1.0"},
    )
    with urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", errors="replace")


def _hostname_from_url(value: str) -> str | None:
    candidate = value.strip()
    if not candidate:
        return None

    parsed = urlparse(candidate if "://" in candidate else f"//{candidate}")
    return parsed.hostname


def _extract_urls(raw: str) -> list[str]:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        log.warning("wayback_json_invalid", error=str(exc))
        return [line.strip() for line in raw.splitlines() if line.strip()]

    if not isinstance(data, list):
        log.warning("wayback_json_unexpected", data_type=type(data).__name__)
        return []

    urls: list[str] = []
    for row_index, row in enumerate(data):
        if row_index == 0 and row == ["original"]:
            continue
        if isinstance(row, list) and row and isinstance(row[0], str):
            urls.append(row[0])
        elif isinstance(row, str):
            urls.append(row)
    return urls


async def run_wayback(domain: str, artifacts_dir: str) -> list[str]:
    """Query the Wayback CDX API and return normalized subdomain assets."""
    output_file = _artifact_file(artifacts_dir, domain)
    log.info("wayback_started", domain=domain)
    raw = ""

    try:
        raw = await asyncio.wait_for(
            asyncio.to_thread(_fetch_wayback, domain, WAYBACK_TIMEOUT_S),
            timeout=WAYBACK_TIMEOUT_S + 5,
        )
    except (asyncio.TimeoutError, HTTPError, URLError, TimeoutError, OSError) as exc:
        log.warning(
            "wayback_failed",
            domain=domain,
            error=str(exc),
            error_type=type(exc).__name__,
        )
        _write_artifact(output_file, raw)
        return []

    _write_artifact(output_file, raw)

    urls = _extract_urls(raw)
    candidates = [
        hostname
        for url in urls
        if (hostname := _hostname_from_url(url)) is not None
    ]
    subdomains = deduplicate_subdomains(candidates, [domain])
    log.info(
        "wayback_complete",
        domain=domain,
        candidates=len(candidates),
        normalized=len(subdomains),
        artifact=str(output_file),
    )
    return subdomains
