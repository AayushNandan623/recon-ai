from __future__ import annotations

import asyncio
import json
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import structlog

log = structlog.get_logger()

CRTSH_URL = "https://crt.sh/?q=%.{domain}&output=json"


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


async def run_crtsh(domain: str, artifacts_dir: str) -> list[str]:
    """
    Query crt.sh Certificate Transparency logs.

    Uses the stdlib HTTP client in a worker thread to avoid adding dependencies
    in this phase. The caller handles outer timeout isolation.
    """
    output_file = _artifact_file(artifacts_dir, domain)
    log.info("crtsh_started", domain=domain)
    try:
        raw = await asyncio.to_thread(_fetch_crtsh, domain, 25)
    except (HTTPError, URLError, TimeoutError, OSError) as exc:
        log.warning(
            "crtsh_failed",
            domain=domain,
            error=str(exc),
            error_type=type(exc).__name__,
        )
        return []

    _write_artifact(output_file, raw)

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        log.warning("crtsh_json_invalid", domain=domain, error=str(exc))
        return []

    if not isinstance(data, list):
        log.warning("crtsh_json_unexpected", domain=domain, data_type=type(data).__name__)
        return []

    subdomains: set[str] = set()
    for entry in data:
        if not isinstance(entry, dict):
            continue
        name_value = entry.get("name_value")
        if not isinstance(name_value, str):
            continue
        for name in name_value.splitlines():
            cleaned = name.strip().lstrip("*.").rstrip(".").lower()
            if cleaned:
                subdomains.add(cleaned)

    return sorted(subdomains)
