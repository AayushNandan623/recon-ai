from __future__ import annotations

import asyncio
import shutil
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import structlog
from sqlalchemy import func, select

from db.models import Asset, AssetSnapshot, Target
from db.session import async_session
from recon.capabilities import registry
from recon.checkpoint import set_phase_status
from recon.fingerprints import normalize_dns_name
from recon.normalizer import normalize_subdomain
from recon.sources.httpx import HTTPProbe, probes_to_jsonl, run_httpx_batch

log = structlog.get_logger()

HTTP_BATCH_SIZE = 200
HTTP_BATCH_TIMEOUT_SECONDS = 180
HTTP_RETRIES = 1

ADMIN_PATTERNS = (
    "admin",
    "administrator",
    "panel",
    "dashboard",
    "portal",
    "console",
    "manage",
    "management",
    "control",
    "wp-admin",
)
LOGIN_PATTERNS = (
    "login",
    "signin",
    "sign-in",
    "auth",
    "sso",
    "oauth",
    "authenticate",
    "session",
    "logon",
)


def _now_utc() -> datetime:
    return datetime.now(UTC)


def _phase_artifacts_dir(artifacts_dir: str | None) -> str:
    base = Path(artifacts_dir or "artifacts")
    return str(base if base.name == "http" else base / "http")


def _batches(values: list[str], size: int = HTTP_BATCH_SIZE) -> list[list[str]]:
    return [values[index : index + size] for index in range(0, len(values), size)]


def _capability_available() -> bool:
    capability = registry.get("binary.httpx")
    if capability is None:
        return shutil.which("httpx") is not None
    return capability.available


def _detect_panels(host: str, probe: HTTPProbe) -> tuple[bool, bool]:
    combined = f"{host} {probe.url} {probe.final_url} {probe.title}".lower()
    has_admin = any(pattern in combined for pattern in ADMIN_PATTERNS)
    has_login = any(pattern in combined for pattern in LOGIN_PATTERNS)
    return has_admin, has_login


def _merge_unique(*values: list[str]) -> list[str]:
    merged: set[str] = set()
    for value_list in values:
        merged.update(value for value in value_list if value)
    return sorted(merged)


async def _load_hosts(target_id: int, root_domains: list[str] | None) -> list[str]:
    async with async_session() as session:
        assets = (
            await session.execute(
                select(Asset.value)
                .where(Asset.target_id == target_id)
                .where(Asset.asset_type == "subdomain")
                .where(Asset.dns_resolves.is_(True))
            )
        ).scalars().all()

    hosts = sorted({normalize_dns_name(asset) for asset in assets if asset})
    if root_domains:
        hosts = [
            host
            for host in hosts
            if normalize_subdomain(host, root_domains) is not None
        ]
    return hosts


async def _persist_probes(
    target_id: int,
    scan_run_id: int,
    probes: list[HTTPProbe],
) -> tuple[int, int]:
    grouped: dict[str, list[HTTPProbe]] = defaultdict(list)
    for probe in probes:
        grouped[probe.host].append(probe)

    updated = 0
    alive = 0
    now = _now_utc()
    hosts = list(grouped)

    for batch in _batches(hosts):
        async with async_session() as session:
            assets = (
                await session.execute(
                    select(Asset)
                    .where(Asset.target_id == target_id)
                    .where(Asset.asset_type == "subdomain")
                    .where(Asset.value.in_(batch))
                )
            ).scalars().all()
            by_value = {asset.value: asset for asset in assets}

            for host in batch:
                asset = by_value.get(host)
                if not asset:
                    continue

                host_probes = grouped[host]
                best = max(
                    host_probes,
                    key=lambda probe: (
                        probe.status_code is not None,
                        200 <= (probe.status_code or 0) < 400,
                        len(probe.technologies),
                    ),
                )
                https_probe = next(
                    (probe for probe in host_probes if probe.scheme == "https"),
                    None,
                )
                http_probe = next(
                    (probe for probe in host_probes if probe.scheme == "http"),
                    None,
                )
                has_admin, has_login = _detect_panels(host, best)

                asset.last_seen = now
                asset.last_scan_id = scan_run_id
                asset.http_status = http_probe.status_code if http_probe else asset.http_status
                asset.https_status = (
                    https_probe.status_code if https_probe else asset.https_status
                )
                if http_probe and http_probe.title:
                    asset.http_title = http_probe.title
                if https_probe and https_probe.title:
                    asset.https_title = https_probe.title
                asset.http_server = best.server or asset.http_server
                asset.technologies = _merge_unique(
                    asset.technologies or [],
                    *(probe.technologies for probe in host_probes),
                )
                asset.redirect_chain = _merge_unique(
                    *(probe.redirect_chain for probe in host_probes)
                )
                asset.response_hash = best.response_hash or asset.response_hash
                asset.has_admin_panel = bool(asset.has_admin_panel or has_admin)
                asset.has_login_panel = bool(asset.has_login_panel or has_login)
                asset.is_alive = asset.is_alive or any(probe.alive for probe in host_probes)
                updated += 1
                if any(probe.alive for probe in host_probes):
                    alive += 1

                session.add(
                    AssetSnapshot(
                        asset_id=asset.id,
                        scan_run_id=scan_run_id,
                        is_alive=asset.is_alive,
                        a_records=asset.a_records or [],
                        cname=asset.cname or "",
                        http_status=asset.http_status,
                        https_status=asset.https_status,
                        http_title=asset.https_title or asset.http_title,
                        technologies=asset.technologies or [],
                        is_takeover_candidate=asset.is_takeover_candidate,
                        cloud_provider=asset.cloud_provider,
                        response_hash=asset.response_hash,
                    )
                )

            await session.commit()

    async with async_session() as session:
        target = await session.get(Target, target_id)
        if target:
            alive_count = await session.execute(
                select(func.count(Asset.id))
                .where(Asset.target_id == target_id)
                .where(Asset.asset_type == "subdomain")
                .where(Asset.is_alive.is_(True))
            )
            target.alive_count = int(alive_count.scalar_one())
        await session.commit()

    return updated, alive


def _summarize(probes: list[HTTPProbe], failures: int, timed_out: int) -> dict[str, Any]:
    status_codes: dict[str, int] = {}
    tech: dict[str, int] = {}
    screenshot_prepared = 0
    for probe in probes:
        if probe.status_code is not None:
            key = str(probe.status_code)
            status_codes[key] = status_codes.get(key, 0) + 1
        for item in probe.technologies:
            tech[item] = tech.get(item, 0) + 1
        if probe.screenshot.get("prepared"):
            screenshot_prepared += 1

    return {
        "probes": len(probes),
        "alive_http": sum(1 for probe in probes if probe.alive),
        "hosts_with_http": len({probe.host for probe in probes}),
        "status_codes": dict(sorted(status_codes.items())),
        "top_technologies": dict(sorted(tech.items(), key=lambda item: (-item[1], item[0]))[:25]),
        "redirects_seen": sum(1 for probe in probes if probe.redirect_chain),
        "screenshots_prepared": screenshot_prepared,
        "batches_failed": failures,
        "batches_timed_out": timed_out,
    }


async def run_http_phase(
    target_id: int,
    scan_run_id: int,
    root_domains: list[str] | None = None,
    artifacts_dir: str | None = None,
) -> dict[str, Any]:
    await set_phase_status(scan_run_id, "http", "running")

    if not _capability_available():
        summary = {"probes": 0, "alive_http": 0, "error": "httpx binary not available"}
        await set_phase_status(
            scan_run_id,
            "http",
            "skipped",
            items_processed=0,
            items_total=0,
            result_summary=summary,
            error_message=summary["error"],
        )
        return {"results": [], **summary}

    hosts = await _load_hosts(target_id, root_domains)
    if not hosts:
        summary = {"probes": 0, "alive_http": 0, "hosts_with_http": 0}
        await set_phase_status(
            scan_run_id,
            "http",
            "skipped",
            items_processed=0,
            items_total=0,
            result_summary=summary,
            error_message="no DNS-resolving assets available for HTTP probing",
        )
        return {"results": [], **summary}

    phase_artifacts_dir = _phase_artifacts_dir(artifacts_dir)
    runs = await asyncio.gather(
        *(
            run_httpx_batch(
                batch,
                phase_artifacts_dir,
                batch_index=index,
                timeout_seconds=HTTP_BATCH_TIMEOUT_SECONDS,
                retries=HTTP_RETRIES,
            )
            for index, batch in enumerate(_batches(hosts), start=1)
        )
    )
    probes = [probe for run in runs for probe in run.probes]
    failures = sum(1 for run in runs if not run.ok)
    timed_out = sum(1 for run in runs if run.timed_out)

    Path(phase_artifacts_dir).mkdir(parents=True, exist_ok=True)
    (Path(phase_artifacts_dir) / "http_probes.normalized.jsonl").write_text(
        probes_to_jsonl(probes),
        encoding="utf-8",
    )

    updated, alive = await _persist_probes(target_id, scan_run_id, probes) if probes else (0, 0)
    summary = {
        **_summarize(probes, failures, timed_out),
        "hosts_total": len(hosts),
        "assets_updated": updated,
        "assets_alive_http": alive,
        "partial_success": bool(probes and failures),
    }
    status = "complete" if probes else "failed"
    await set_phase_status(
        scan_run_id,
        "http",
        status,
        items_processed=len({probe.host for probe in probes}),
        items_total=len(hosts),
        result_summary=summary,
        error_message=None if probes else "httpx returned no usable probe results",
    )

    log.info(
        "http_phase_complete",
        target_id=target_id,
        scan_run_id=scan_run_id,
        hosts=len(hosts),
        probes=len(probes),
        alive_http=summary["alive_http"],
        failures=failures,
        timed_out=timed_out,
    )
    return {"results": [probe.as_dict() for probe in probes], **summary}
