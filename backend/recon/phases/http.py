import asyncio
import hashlib
import re

import httpx
from sqlalchemy import select

from db.models import Asset
from db.session import async_session
from recon.progress import phase_done, phase_started

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def _title(html: str) -> str:
    match = TITLE_RE.search(html or "")
    if not match:
        return ""
    return re.sub(r"\s+", " ", match.group(1)).strip()[:500]


def _tech(headers: httpx.Headers, body: str) -> list[str]:
    values: set[str] = set()
    server = headers.get("server", "")
    powered = headers.get("x-powered-by", "")
    if server:
        values.add(server.split("/")[0])
    if powered:
        values.add(powered.split("/")[0])
    lowered = body.lower()
    if "wp-content" in lowered:
        values.add("WordPress")
    if "react" in lowered:
        values.add("React")
    if "graphql" in lowered:
        values.add("GraphQL")
    return sorted(values)


async def _probe_one(asset: Asset) -> tuple[int, dict]:
    result = {
        "http_status": None,
        "https_status": None,
        "http_title": "",
        "https_title": "",
        "http_server": "",
        "technologies": [],
        "redirect_chain": [],
        "response_hash": "",
        "has_login_panel": False,
        "has_admin_panel": False,
    }
    async with httpx.AsyncClient(timeout=10, follow_redirects=True, verify=False) as client:
        for scheme in ["http", "https"]:
            try:
                response = await client.get(f"{scheme}://{asset.value}")
            except Exception:
                continue
            body = response.text[:200_000]
            result[f"{scheme}_status"] = response.status_code
            result[f"{scheme}_title"] = _title(body)
            result["http_server"] = result["http_server"] or response.headers.get("server", "")
            result["technologies"] = sorted(
                set(result["technologies"]) | set(_tech(response.headers, body))
            )
            result["redirect_chain"] = [str(r.url) for r in response.history] + [
                str(response.url)
            ]
            result["response_hash"] = hashlib.sha256(body.encode(errors="ignore")).hexdigest()
            lowered = f"{body[:50000]} {response.url}".lower()
            result["has_login_panel"] = result["has_login_panel"] or any(
                word in lowered for word in ["login", "sign in", "signin", "sso"]
            )
            result["has_admin_panel"] = result["has_admin_panel"] or "admin" in lowered
    return asset.id, result


async def run_http_phase(target_id: int, scan_run_id: int, artifacts_dir: str) -> dict:
    await phase_started(scan_run_id, "http")
    async with async_session() as session:
        assets = (
            await session.execute(
                select(Asset).where(Asset.target_id == target_id).where(Asset.is_alive == True)
            )
        ).scalars().all()

    semaphore = asyncio.Semaphore(25)

    async def bounded(asset: Asset) -> tuple[int, dict]:
        async with semaphore:
            return await _probe_one(asset)

    results = await asyncio.gather(*[bounded(asset) for asset in assets], return_exceptions=True)
    updates = [result for result in results if isinstance(result, tuple)]

    async with async_session() as session:
        for asset_id, data in updates:
            asset = await session.get(Asset, asset_id)
            if not asset:
                continue
            for key, value in data.items():
                setattr(asset, key, value)
            asset.is_alive = bool(data["http_status"] or data["https_status"] or asset.dns_resolves)
        await session.commit()

    result = {"checked": len(assets), "http_alive": len(updates)}
    await phase_done(scan_run_id, "http", result)
    return result
