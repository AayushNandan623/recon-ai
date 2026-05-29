from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import structlog

from recon.normalizer import deduplicate_subdomains

log = structlog.get_logger()

CRTSH_URL = "https://crt.sh/?q=%.{domain}&output=json"
CRTSH_TIMEOUT_S = 20


def _artifact_file(artifacts_dir: str, domain: str) -> Path:
    safe_domain = domain.replace("*", "").replace("/", "_").replace(":", "_")
    return Path(artifacts_dir) / f"crtsh_{safe_domain}.json"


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


def _fetch_crtsh(domain: str, timeout: int) -> str:
    request = Request(
        CRTSH_URL.format(domain=domain),
        headers={"User-Agent": "ReconAI/1.0"},
    )
    with urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", errors="replace")


def _extract_from_records(data: object) -> list[str]:
    if not isinstance(data, list):
        return []

    candidates: list[str] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        name_value = entry.get("name_value")
        if not isinstance(name_value, str):
            continue
        candidates.extend(name.strip() for name in name_value.splitlines())
    return candidates


def _extract_from_raw(raw: str, domain: str) -> list[str]:
    escaped = re.escape(domain.strip().lower().lstrip("*.").rstrip("."))
    pattern = re.compile(
        rf"(?:\*\.)?([a-z0-9](?:[a-z0-9.-]{{0,251}}[a-z0-9])?\.{escaped})",
        re.IGNORECASE,
    )
    return [match.group(1) for match in pattern.finditer(raw)]


async def run_crtsh(domain: str, artifacts_dir: str) -> list[str]:
    """
    Query crt.sh Certificate Transparency logs and return normalized assets.

    Uses the stdlib HTTP client in a worker thread to avoid adding dependencies.
    Network and parsing failures are contained inside this source.
    """
    output_file = _artifact_file(artifacts_dir, domain)
    log.info("crtsh_started", domain=domain)
    raw = ""
    try:
        raw = await asyncio.wait_for(
            asyncio.to_thread(_fetch_crtsh, domain, CRTSH_TIMEOUT_S),
            timeout=CRTSH_TIMEOUT_S + 5,
        )
    except (asyncio.TimeoutError, HTTPError, URLError, TimeoutError, OSError) as exc:
        log.warning(
            "crtsh_failed",
            domain=domain,
            error=str(exc),
            error_type=type(exc).__name__,
        )
        _write_artifact(output_file, raw)
        return []

    _write_artifact(output_file, raw)

    candidates: list[str] = []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        log.warning("crtsh_json_invalid", domain=domain, error=str(exc))
        candidates = _extract_from_raw(raw, domain)
    else:
        candidates = _extract_from_records(data)
        if not candidates and not isinstance(data, list):
            log.warning(
                "crtsh_json_unexpected",
                domain=domain,
                data_type=type(data).__name__,
            )
            candidates = _extract_from_raw(raw, domain)

    subdomains = deduplicate_subdomains(candidates, [domain])
    log.info(
        "crtsh_complete",
        domain=domain,
        candidates=len(candidates),
        normalized=len(subdomains),
        artifact=str(output_file),
    )
    return subdomains
