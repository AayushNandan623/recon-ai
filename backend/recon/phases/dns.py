from __future__ import annotations

import asyncio
import json
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterable

import structlog
from sqlalchemy import select

from db.models import Asset, AssetSnapshot
from db.session import async_session
from recon.checkpoint import set_phase_status
from recon.cloud_detect import CloudDetection, detect_provider
from recon.fingerprints import normalize_dns_name
from recon.normalizer import normalize_subdomain

log = structlog.get_logger()

DEFAULT_BATCH_SIZE = 250
DEFAULT_CONCURRENCY = 100
DEFAULT_CACHE_TTL_SECONDS = 900
DEFAULT_RECORD_TIMEOUT_SECONDS = 4.0
DEFAULT_RETRIES = 2
MAX_CNAME_DEPTH = 8
DNS_RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT")


@dataclass(slots=True)
class DNSQueryResult:
    hostname: str
    record_type: str
    records: list[str] = field(default_factory=list)
    status: str = "ok"
    error: str = ""
    attempts: int = 0
    duration_ms: int = 0
    cached: bool = False

    @property
    def ok(self) -> bool:
        return self.status in {"ok", "no_answer", "nxdomain"}

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DNSEnrichmentResult:
    hostname: str
    a_records: list[str] = field(default_factory=list)
    aaaa_records: list[str] = field(default_factory=list)
    cname: str = ""
    cname_chain: list[str] = field(default_factory=list)
    mx_records: list[str] = field(default_factory=list)
    ns_records: list[str] = field(default_factory=list)
    txt_records: list[str] = field(default_factory=list)
    dns_resolves: bool = False
    cloud_provider: str = ""
    cdn: str = ""
    is_takeover_candidate: bool = False
    takeover_service: str = ""
    takeover_status: str = "unverified"
    provider_matches: list[dict[str, str]] = field(default_factory=list)
    dangling_candidates: list[dict[str, str]] = field(default_factory=list)
    queries: dict[str, DNSQueryResult] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    duration_ms: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "hostname": self.hostname,
            "a_records": self.a_records,
            "aaaa_records": self.aaaa_records,
            "cname": self.cname,
            "cname_chain": self.cname_chain,
            "mx_records": self.mx_records,
            "ns_records": self.ns_records,
            "txt_records": self.txt_records,
            "dns_resolves": self.dns_resolves,
            "cloud_provider": self.cloud_provider,
            "cdn": self.cdn,
            "is_takeover_candidate": self.is_takeover_candidate,
            "takeover_service": self.takeover_service,
            "takeover_status": self.takeover_status,
            "provider_matches": self.provider_matches,
            "dangling_candidates": self.dangling_candidates,
            "queries": {
                record_type: query.as_dict()
                for record_type, query in sorted(self.queries.items())
            },
            "errors": self.errors,
            "duration_ms": self.duration_ms,
        }


class DNSCache:
    def __init__(self, ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS) -> None:
        self.ttl_seconds = ttl_seconds
        self._values: dict[tuple[str, str], tuple[float, DNSQueryResult]] = {}
        self._lock = asyncio.Lock()

    async def get(self, hostname: str, record_type: str) -> DNSQueryResult | None:
        key = (normalize_dns_name(hostname), record_type.upper())
        async with self._lock:
            cached = self._values.get(key)
            if cached is None:
                return None
            expires_at, result = cached
            if expires_at <= time.monotonic():
                self._values.pop(key, None)
                return None
            return DNSQueryResult(**{**result.as_dict(), "cached": True})

    async def set(self, result: DNSQueryResult) -> None:
        key = (normalize_dns_name(result.hostname), result.record_type.upper())
        async with self._lock:
            self._values[key] = (
                time.monotonic() + self.ttl_seconds,
                DNSQueryResult(**{**result.as_dict(), "cached": False}),
            )


class AsyncDNSResolver:
    def __init__(
        self,
        *,
        timeout_seconds: float = DEFAULT_RECORD_TIMEOUT_SECONDS,
        retries: int = DEFAULT_RETRIES,
        cache: DNSCache | None = None,
        nameservers: list[str] | None = None,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self.retries = retries
        self.cache = cache or DNSCache()
        self._dns = self._load_dnspython()
        self._resolver = self._build_resolver(nameservers)

    @staticmethod
    def _load_dnspython() -> dict[str, Any]:
        try:
            import dns.asyncresolver
            import dns.exception
            import dns.resolver
        except ImportError as exc:
            raise RuntimeError(
                "dnspython is required for async DNS enrichment; install dnspython>=2.8"
            ) from exc
        return {
            "asyncresolver": dns.asyncresolver,
            "exception": dns.exception,
            "resolver": dns.resolver,
        }

    def _build_resolver(self, nameservers: list[str] | None) -> Any:
        resolver = self._dns["asyncresolver"].Resolver()
        resolver.timeout = self.timeout_seconds
        resolver.lifetime = self.timeout_seconds
        if nameservers:
            resolver.nameservers = nameservers
        return resolver

    async def resolve(self, hostname: str, record_type: str) -> DNSQueryResult:
        normalized_hostname = normalize_dns_name(hostname)
        normalized_type = record_type.upper()
        cached = await self.cache.get(normalized_hostname, normalized_type)
        if cached:
            return cached

        started = time.perf_counter()
        attempts = 0
        last_error = ""
        status = "error"
        records: list[str] = []

        for attempt in range(1, self.retries + 2):
            attempts = attempt
            try:
                answer = await asyncio.wait_for(
                    self._resolver.resolve(normalized_hostname, normalized_type),
                    timeout=self.timeout_seconds + 0.25,
                )
                records = _extract_records(answer, normalized_type)
                status = "ok" if records else "no_answer"
                last_error = ""
                break
            except self._dns["resolver"].NXDOMAIN:
                status = "nxdomain"
                last_error = ""
                break
            except self._dns["resolver"].NoAnswer:
                status = "no_answer"
                last_error = ""
                break
            except (
                self._dns["resolver"].NoNameservers,
                self._dns["exception"].Timeout,
                asyncio.TimeoutError,
            ) as exc:
                status = "timeout" if _is_timeout(exc) else "error"
                last_error = f"{type(exc).__name__}: {exc}"
                if attempt <= self.retries:
                    await asyncio.sleep(0.1 * attempt)
                    continue
                break
            except Exception as exc:
                status = "error"
                last_error = f"{type(exc).__name__}: {exc}"
                break

        result = DNSQueryResult(
            hostname=normalized_hostname,
            record_type=normalized_type,
            records=sorted(set(records)),
            status=status,
            error=last_error,
            attempts=attempts,
            duration_ms=int((time.perf_counter() - started) * 1000),
        )
        await self.cache.set(result)
        return result


def _now_utc() -> datetime:
    return datetime.now(UTC)


def _is_timeout(exc: BaseException) -> bool:
    return isinstance(exc, asyncio.TimeoutError) or "timed out" in str(exc).lower()


def _extract_records(answer: Any, record_type: str) -> list[str]:
    records: list[str] = []
    for item in answer:
        if record_type in {"CNAME", "NS"}:
            target = getattr(item, "target", None)
            records.append(normalize_dns_name(str(target or item)))
        elif record_type == "MX":
            exchange = normalize_dns_name(str(getattr(item, "exchange", "")))
            preference = getattr(item, "preference", None)
            records.append(
                f"{preference} {exchange}" if preference is not None else exchange
            )
        elif record_type == "TXT" and hasattr(item, "strings"):
            records.append(
                b"".join(item.strings).decode("utf-8", errors="replace").strip()
            )
        else:
            records.append(str(item).strip())
    return [record for record in records if record]


def _batches(values: list[str], size: int = DEFAULT_BATCH_SIZE) -> list[list[str]]:
    return [values[index : index + size] for index in range(0, len(values), size)]


def _dedupe_sorted(values: Iterable[str]) -> list[str]:
    return sorted({value for value in values if value})


def _dedupe_preserve_order(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    deduped: list[str] = []
    for value in values:
        if not value or value in seen:
            continue
        seen.add(value)
        deduped.append(value)
    return deduped


async def enrich_hostname(
    hostname: str,
    resolver: AsyncDNSResolver,
    *,
    semaphore: asyncio.Semaphore | None = None,
) -> DNSEnrichmentResult:
    started = time.perf_counter()
    normalized_hostname = normalize_dns_name(hostname)

    async def query(record_type: str) -> DNSQueryResult:
        if semaphore is None:
            return await resolver.resolve(normalized_hostname, record_type)
        async with semaphore:
            return await resolver.resolve(normalized_hostname, record_type)

    query_results = await asyncio.gather(
        *(query(record_type) for record_type in DNS_RECORD_TYPES)
    )
    queries = {result.record_type: result for result in query_results}

    cname_chain = list(queries["CNAME"].records)
    seen_cnames = set(cname_chain)
    current = cname_chain[-1] if cname_chain else ""
    while current and len(cname_chain) < MAX_CNAME_DEPTH:
        if semaphore is None:
            next_result = await resolver.resolve(current, "CNAME")
        else:
            async with semaphore:
                next_result = await resolver.resolve(current, "CNAME")
        if next_result.record_type == "CNAME":
            queries[f"CNAME:{current}"] = next_result
        next_targets = [
            target for target in next_result.records if target not in seen_cnames
        ]
        if not next_targets:
            break
        current = next_targets[0]
        seen_cnames.add(current)
        cname_chain.append(current)

    a_records = _dedupe_sorted(queries["A"].records)
    aaaa_records = _dedupe_sorted(queries["AAAA"].records)
    mx_records = _dedupe_sorted(queries["MX"].records)
    ns_records = _dedupe_sorted(queries["NS"].records)
    txt_records = _dedupe_sorted(queries["TXT"].records)
    cname_chain = _dedupe_preserve_order(cname_chain)
    detection: CloudDetection = detect_provider(
        cnames=cname_chain, nameservers=ns_records
    )
    errors = [
        f"{key}: {query_result.error}"
        for key, query_result in queries.items()
        if query_result.error
    ]

    return DNSEnrichmentResult(
        hostname=normalized_hostname,
        a_records=a_records,
        aaaa_records=aaaa_records,
        cname=cname_chain[0] if cname_chain else "",
        cname_chain=cname_chain,
        mx_records=mx_records,
        ns_records=ns_records,
        txt_records=txt_records,
        dns_resolves=bool(a_records or aaaa_records),
        cloud_provider=detection.provider,
        cdn=detection.cdn,
        is_takeover_candidate=detection.is_takeover_candidate,
        takeover_service=detection.takeover_service,
        takeover_status="unverified" if detection.is_takeover_candidate else "",
        provider_matches=[match.as_dict() for match in detection.matches],
        dangling_candidates=[
            match.as_dict() for match in detection.dangling_candidates
        ],
        queries=queries,
        errors=errors,
        duration_ms=int((time.perf_counter() - started) * 1000),
    )


async def enrich_hostnames(
    hostnames: list[str],
    *,
    concurrency: int = DEFAULT_CONCURRENCY,
    resolver: AsyncDNSResolver | None = None,
) -> list[DNSEnrichmentResult]:
    dns_resolver = resolver or AsyncDNSResolver()
    semaphore = asyncio.Semaphore(concurrency)
    normalized = [normalize_dns_name(hostname) for hostname in hostnames]
    normalized = sorted({hostname for hostname in normalized if hostname})
    return await asyncio.gather(
        *(
            enrich_hostname(hostname, dns_resolver, semaphore=semaphore)
            for hostname in normalized
        )
    )


async def _load_asset_hostnames(
    target_id: int, subdomains: list[str] | None
) -> list[str]:
    if subdomains:
        return sorted(
            {normalize_dns_name(subdomain) for subdomain in subdomains if subdomain}
        )

    async with async_session() as session:
        assets = (
            (
                await session.execute(
                    select(Asset.value)
                    .where(Asset.target_id == target_id)
                    .where(Asset.asset_type == "subdomain")
                )
            )
            .scalars()
            .all()
        )
    return sorted({normalize_dns_name(asset) for asset in assets if asset})


async def _persist_results(
    target_id: int,
    scan_run_id: int,
    results: list[DNSEnrichmentResult],
) -> tuple[int, int]:
    updated = 0
    snapshots = 0
    now = _now_utc()

    for batch in _batches(results):
        values = [result.hostname for result in batch]
        async with async_session() as session:
            assets = (
                (
                    await session.execute(
                        select(Asset)
                        .where(Asset.target_id == target_id)
                        .where(Asset.asset_type == "subdomain")
                        .where(Asset.value.in_(values))
                    )
                )
                .scalars()
                .all()
            )
            by_value = {asset.value: asset for asset in assets}

            for result in batch:
                asset = by_value.get(result.hostname)
                if not asset:
                    continue
                asset.last_seen = now
                asset.last_scan_id = scan_run_id
                asset.a_records = result.a_records
                asset.aaaa_records = result.aaaa_records
                asset.cname = result.cname
                asset.cname_chain = result.cname_chain
                asset.mx_records = result.mx_records
                asset.ns_records = result.ns_records
                asset.txt_records = result.txt_records
                asset.dns_resolves = result.dns_resolves
                asset.is_alive = result.dns_resolves
                asset.cloud_provider = result.cloud_provider
                asset.cdn = result.cdn
                asset.is_takeover_candidate = result.is_takeover_candidate
                asset.takeover_service = result.takeover_service
                asset.takeover_status = result.takeover_status or "unverified"
                updated += 1

                session.add(
                    AssetSnapshot(
                        asset_id=asset.id,
                        scan_run_id=scan_run_id,
                        is_alive=result.dns_resolves,
                        a_records=result.a_records,
                        cname=result.cname,
                        is_takeover_candidate=result.is_takeover_candidate,
                        cloud_provider=result.cloud_provider,
                    )
                )
                snapshots += 1

            await session.commit()

    return updated, snapshots


def _write_dns_artifact(
    artifacts_dir: str | None,
    results: list[DNSEnrichmentResult],
) -> str | None:
    if not artifacts_dir:
        return None
    path = Path(artifacts_dir) / "dns" / "dnsx.jsonl"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        content = "".join(
            json.dumps(result.as_dict(), sort_keys=True) + "\n" for result in results
        )
        path.write_text(content, encoding="utf-8")
        return str(path)
    except OSError as exc:
        log.warning(
            "dns_artifact_write_failed",
            path=str(path),
            error=str(exc),
            error_type=type(exc).__name__,
        )
        return None


def _summarize(results: list[DNSEnrichmentResult]) -> dict[str, Any]:
    query_statuses: dict[str, int] = {}
    providers: dict[str, int] = {}
    cdns: dict[str, int] = {}
    for result in results:
        for query in result.queries.values():
            query_statuses[query.status] = query_statuses.get(query.status, 0) + 1
        if result.cloud_provider:
            providers[result.cloud_provider] = (
                providers.get(result.cloud_provider, 0) + 1
            )
        if result.cdn:
            cdns[result.cdn] = cdns.get(result.cdn, 0) + 1

    resolved = sum(1 for result in results if result.dns_resolves)
    takeover_candidates = sum(1 for result in results if result.is_takeover_candidate)
    return {
        "count": len(results),
        "resolved": resolved,
        "unresolved": len(results) - resolved,
        "takeover_candidates_prepared": takeover_candidates,
        "providers": dict(sorted(providers.items())),
        "cdns": dict(sorted(cdns.items())),
        "query_statuses": dict(sorted(query_statuses.items())),
        "with_errors": sum(1 for result in results if result.errors),
    }


async def run_dns_phase(
    target_id: int,
    scan_run_id: int,
    root_domains: list[str] | None = None,
    subdomains: list[str] | None = None,
    artifacts_dir: str | None = None,
) -> dict[str, Any]:
    await set_phase_status(scan_run_id, "dns", "running")

    hostnames = await _load_asset_hostnames(target_id, subdomains)
    if root_domains:
        hostnames = [
            hostname
            for hostname in hostnames
            if normalize_subdomain(hostname, root_domains) is not None
        ]

    if not hostnames:
        artifact_path = _write_dns_artifact(artifacts_dir, [])
        summary = {
            "count": 0,
            "resolved": 0,
            "unresolved": 0,
            "takeover_candidates_prepared": 0,
            "providers": {},
            "cdns": {},
            "query_statuses": {},
            "with_errors": 0,
            "artifact_path": artifact_path,
        }
        await set_phase_status(
            scan_run_id,
            "dns",
            "skipped",
            items_processed=0,
            items_total=0,
            result_summary=summary,
            error_message="no subdomains available for DNS enrichment",
        )
        return {"results": [], **summary}

    try:
        results = await enrich_hostnames(hostnames)
    except RuntimeError as exc:
        summary = {
            "count": 0,
            "resolved": 0,
            "artifact_path": _write_dns_artifact(artifacts_dir, []),
            "error": str(exc),
        }
        await set_phase_status(
            scan_run_id,
            "dns",
            "failed",
            items_processed=0,
            items_total=len(hostnames),
            result_summary=summary,
            error_message=str(exc),
        )
        log.error(
            "dns_phase_dependency_missing", scan_run_id=scan_run_id, error=str(exc)
        )
        return {"results": [], **summary}

    artifact_path = _write_dns_artifact(artifacts_dir, results)
    updated, snapshots = await _persist_results(target_id, scan_run_id, results)
    summary = {
        **_summarize(results),
        "updated": updated,
        "snapshots": snapshots,
        "artifact_path": artifact_path,
    }
    await set_phase_status(
        scan_run_id,
        "dns",
        "complete",
        items_processed=len(results),
        items_total=len(hostnames),
        result_summary=summary,
    )

    log.info(
        "dns_phase_complete",
        target_id=target_id,
        scan_run_id=scan_run_id,
        total=len(results),
        resolved=summary["resolved"],
        takeover_candidates=summary["takeover_candidates_prepared"],
        providers=summary["providers"],
        cdns=summary["cdns"],
    )
    return {
        "results": [result.as_dict() for result in results],
        **summary,
    }
