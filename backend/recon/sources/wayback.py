import os
import re

import httpx
import structlog

log = structlog.get_logger()


async def run_wayback(domain: str, artifacts_dir: str) -> list[str]:
    url = (
        "http://web.archive.org/cdx/search/cdx"
        f"?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&limit=100000"
    )
    try:
        async with httpx.AsyncClient(timeout=60) as client:
            response = await client.get(url)
            response.raise_for_status()
    except Exception as exc:
        log.warning("wayback_failed", domain=domain, error=str(exc))
        return []

    try:
        os.makedirs(artifacts_dir, exist_ok=True)
        with open(os.path.join(artifacts_dir, "wayback.txt"), "w", encoding="utf-8") as handle:
            handle.write(response.text)
    except Exception as exc:
        log.warning("wayback_artifact_failed", domain=domain, error=str(exc))

    pattern = re.compile(rf"https?://([a-z0-9._-]+\.{re.escape(domain)})[/:]?", re.I)
    return sorted({match.lower().rstrip(".") for match in pattern.findall(response.text)})
