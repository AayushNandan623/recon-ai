import asyncio
import json
from datetime import datetime

import structlog
from sqlalchemy import select

from db.models import Asset, AssetRelation, AssetSnapshot
from db.session import async_session
from recon.capabilities import registry
from recon.change_detect import detect_all_changes
from recon.cloud_detect import detect_cloud_provider
from recon.progress import phase_done, phase_started

log = structlog.get_logger()


def _parse_dnsx_line(line: str) -> dict | None:
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None
    host = (data.get("host") or data.get("input") or "").lower().rstrip(".")
    if not host:
        return None
    cname_list = data.get("cname", []) or []
    if isinstance(cname_list, str):
        cname_list = [cname_list]
    # dnsx returns the full CNAME chain in resolution order.
    # cname is the final target; cname_chain preserves the full chain.
    cname = cname_list[-1].rstrip(".") if cname_list else ""
    cname_chain = [record.rstrip(".") for record in cname_list]
    a_records = data.get("a", []) or []
    aaaa_records = data.get("aaaa", []) or []
    return {
        "host": host,
        "a_records": a_records,
        "aaaa_records": aaaa_records,
        "cname": cname,
        "cname_chain": cname_chain,
        "mx_records": data.get("mx", []) or [],
        "ns_records": data.get("ns", []) or [],
        "txt_records": data.get("txt", []) or [],
        "dns_resolves": bool(a_records or aaaa_records or cname),
    }


async def _run_dnsx(hosts: list[str], artifacts_dir: str) -> list[dict]:
    if not hosts or not registry.available("binary.dnsx"):
        return []
    input_data = "\n".join(hosts).encode()
    proc = await asyncio.create_subprocess_exec(
        "dnsx",
        "-json",
        "-silent",
        "-a",
        "-aaaa",
        "-cname",
        "-mx",
        "-ns",
        "-txt",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    stdout, _ = await asyncio.wait_for(proc.communicate(input_data), timeout=300)
    text = stdout.decode(errors="ignore")
    try:
        with open(f"{artifacts_dir}/dnsx.jsonl", "w", encoding="utf-8") as handle:
            handle.write(text)
    except Exception:
        pass
    findings = []
    for line in text.splitlines():
        parsed = _parse_dnsx_line(line)
        if parsed:
            findings.append(parsed)
    return findings


async def _fallback_resolve(hosts: list[str]) -> list[dict]:
    async def resolve(host: str) -> dict:
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(host, None)
            ips = sorted({info[4][0] for info in infos if "." in info[4][0]})
            return {
                "host": host,
                "a_records": ips,
                "aaaa_records": [],
                "cname": "",
                "cname_chain": [],
                "mx_records": [],
                "ns_records": [],
                "txt_records": [],
                "dns_resolves": bool(ips),
            }
        except Exception:
            return {
                "host": host,
                "a_records": [],
                "aaaa_records": [],
                "cname": "",
                "cname_chain": [],
                "mx_records": [],
                "ns_records": [],
                "txt_records": [],
                "dns_resolves": False,
            }

    return await asyncio.gather(*[resolve(host) for host in hosts])


async def _create_cname_relations(findings: list[dict], asset_map: dict[str, Asset]) -> None:
    async with async_session() as session:
        for finding in findings:
            if not finding.get("cname"):
                continue
            source_asset = asset_map.get(finding["host"])
            target_asset = asset_map.get(finding["cname"])
            if not source_asset or not target_asset:
                continue
            existing = (
                await session.execute(
                    select(AssetRelation)
                    .where(AssetRelation.source_asset_id == source_asset.id)
                    .where(AssetRelation.relation_type == "cname_points_to")
                )
            ).scalar_one_or_none()
            if not existing:
                session.add(
                    AssetRelation(
                        source_asset_id=source_asset.id,
                        target_asset_id=target_asset.id,
                        relation_type="cname_points_to",
                    )
                )
        await session.commit()


async def run_dns_phase(target_id: int, scan_run_id: int, artifacts_dir: str) -> dict:
    await phase_started(scan_run_id, "dns")
    async with async_session() as session:
        assets = (
            await session.execute(
                select(Asset)
                .where(Asset.target_id == target_id)
                .where(Asset.asset_type == "subdomain")
            )
        ).scalars().all()
    hosts = [asset.value for asset in assets]
    findings = await _run_dnsx(hosts, f"{artifacts_dir}/dns")
    if not findings:
        findings = await _fallback_resolve(hosts)
    by_host = {finding["host"]: finding for finding in findings}

    async with async_session() as session:
        db_assets = (
            await session.execute(select(Asset).where(Asset.target_id == target_id))
        ).scalars().all()
        asset_map = {asset.value: asset for asset in db_assets}
        for asset in db_assets:
            finding = by_host.get(asset.value)
            if not finding:
                asset.dns_resolves = False
                asset.is_alive = False
            else:
                asset.a_records = finding["a_records"]
                asset.aaaa_records = finding["aaaa_records"]
                asset.cname = finding["cname"]
                asset.cname_chain = finding["cname_chain"]
                asset.mx_records = finding["mx_records"]
                asset.ns_records = finding["ns_records"]
                asset.txt_records = finding["txt_records"]
                asset.dns_resolves = finding["dns_resolves"]
                asset.is_alive = finding["dns_resolves"]
                asset.cloud_provider = detect_cloud_provider(
                    asset.a_records, asset.cname, asset.value
                )
            session.add(
                AssetSnapshot(
                    asset_id=asset.id,
                    scan_run_id=scan_run_id,
                    is_alive=asset.is_alive,
                    a_records=asset.a_records,
                    cname=asset.cname,
                    http_status=asset.http_status,
                    https_status=asset.https_status,
                    http_title=asset.http_title,
                    technologies=asset.technologies,
                    is_takeover_candidate=asset.is_takeover_candidate,
                    cloud_provider=asset.cloud_provider,
                    response_hash=asset.response_hash,
                    created_at=datetime.utcnow(),
                )
            )
        await session.commit()

    await _create_cname_relations(findings, asset_map)
    change_count = await detect_all_changes(target_id, scan_run_id)
    result = {
        "checked": len(hosts),
        "resolved": sum(1 for item in findings if item.get("dns_resolves")),
        "changes_detected": change_count,
    }
    await phase_done(scan_run_id, "dns", result)
    return result
