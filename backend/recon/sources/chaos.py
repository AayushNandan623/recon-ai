import json
import os

import httpx
import structlog

from config import settings

log = structlog.get_logger()


async def run_chaos(domain: str, artifacts_dir: str) -> list[str]:
    if not settings.chaos_api_key:
        return []
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.get(
                f"https://dns.projectdiscovery.io/dns/{domain}/subdomains",
                headers={"Authorization": settings.chaos_api_key},
            )
            response.raise_for_status()
            data = response.json()
    except Exception as exc:
        log.warning("chaos_failed", domain=domain, error=str(exc))
        return []

    try:
        os.makedirs(artifacts_dir, exist_ok=True)
        with open(os.path.join(artifacts_dir, "chaos.json"), "w", encoding="utf-8") as handle:
            json.dump(data, handle)
    except Exception:
        pass
    return [f"{sub}.{domain}".lower() for sub in data.get("subdomains", [])]
