import asyncio
import os
import re

import httpx
import structlog

from config import settings

log = structlog.get_logger()

GITHUB_SEARCH_URL = "https://api.github.com/search/code"
DORK_QUERIES = [
    '"{domain}"',
    '"site:{domain}"',
    '"\\.{domain}"',
    '"{domain}" filename:".env"',
    '"{domain}" filename:"config.yml"',
    '"{domain}" filename:"docker-compose.yml"',
]


async def run_github_dork(domain: str, artifacts_dir: str) -> list[str]:
    if not settings.github_token:
        return []
    headers = {
        "Authorization": f"token {settings.github_token}",
        "Accept": "application/vnd.github.v3+json",
    }
    subdomain_pattern = re.compile(rf"[a-z0-9][a-z0-9._-]*\.{re.escape(domain)}", re.I)
    all_text: list[str] = []
    subdomains: set[str] = set()
    async with httpx.AsyncClient(timeout=30) as client:
        for query_template in DORK_QUERIES:
            query = query_template.format(domain=domain)
            try:
                response = await client.get(
                    GITHUB_SEARCH_URL,
                    headers=headers,
                    params={"q": query, "per_page": 100},
                )
                if response.status_code == 403:
                    log.warning("github_rate_limited", domain=domain)
                    break
                response.raise_for_status()
                data = response.json()
            except Exception as exc:
                log.warning("github_dork_failed", domain=domain, query=query, error=str(exc))
                continue

            for item in data.get("items", []):
                repo = item.get("repository", {})
                text = f"{item.get('name', '')} {item.get('path', '')} {repo.get('full_name', '')}"
                all_text.append(text)
                for match in subdomain_pattern.findall(text):
                    subdomains.add(match.lower().rstrip("."))
            await asyncio.sleep(2)

    try:
        os.makedirs(artifacts_dir, exist_ok=True)
        with open(os.path.join(artifacts_dir, "github.txt"), "w", encoding="utf-8") as handle:
            handle.write("\n".join(all_text))
    except Exception:
        pass
    return sorted(subdomains)
