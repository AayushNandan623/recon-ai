import json
import os

import httpx
import structlog

log = structlog.get_logger()


async def run_crtsh(domain: str, artifacts_dir: str) -> list[str]:
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        async with httpx.AsyncClient(timeout=30, follow_redirects=True) as client:
            response = await client.get(url)
            response.raise_for_status()
            data = response.json()
    except Exception as exc:
        log.warning("crtsh_failed", domain=domain, error=str(exc))
        return []

    try:
        os.makedirs(artifacts_dir, exist_ok=True)
        with open(os.path.join(artifacts_dir, "crtsh.json"), "w", encoding="utf-8") as handle:
            json.dump(data, handle)
    except Exception as exc:
        log.warning("crtsh_artifact_failed", domain=domain, error=str(exc))

    subdomains: set[str] = set()
    for entry in data if isinstance(data, list) else []:
        for name in (entry.get("name_value") or "").splitlines():
            value = name.strip().lower().lstrip("*.").rstrip(".")
            if value == domain or value.endswith(f".{domain}"):
                subdomains.add(value)
    return sorted(subdomains)
