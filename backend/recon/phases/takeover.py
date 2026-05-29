from __future__ import annotations

import asyncio
import json
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import structlog
from sqlalchemy import func, select

from db.models import Asset, Finding, Target
from db.session import async_session
from recon.checkpoint import set_phase_status
from recon.fingerprints import (
    TakeoverFingerprintMatch,
    load_takeover_fingerprints,
    match_takeover_fingerprints,
    normalize_dns_name,
)
from recon.normalizer import normalize_subdomain

log = structlog.get_logger()

CONCURRENCY = 20
FETCH_TIMEOUT_SECONDS = 8
FETCH_RETRIES = 1
MAX_BODY_BYTES = 65536


@dataclass(slots=True)
class FetchResult:
    url: str
    status_code: int | None = None
    body: str = ""
    error: str = ""
    duration_ms: int = 0

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class TakeoverEvidence:
    host: str
    service: str
    confidence: str
    cname_chain: list[str]
    cname_match: dict[str, Any]
    fingerprint_matched: bool = False
    status_matched: bool = False
    nxdomain_matched: bool = False
    fetches: list[dict[str, Any]] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _fetch_url_sync(url: str) -> FetchResult:
    started = time.perf_counter()
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "ReconAI defensive takeover fingerprint verifier",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT_SECONDS) as response:
            raw = response.read(MAX_BODY_BYTES)
            body = raw.decode("utf-8", errors="replace")
            status_code = getattr(response, "status", None)
            return FetchResult(
                url=url,
                status_code=status_code,
                body=body,
                duration_ms=int((time.perf_counter() - started) * 1000),
            )
    except urllib.error.HTTPError as exc:
        raw = exc.read(MAX_BODY_BYTES)
        return FetchResult(
            url=url,
            status_code=exc.code,
            body=raw.decode("utf-8", errors="replace"),
            error=str(exc),
            duration_ms=int((time.perf_counter() - started) * 1000),
        )
    except Exception as exc:
        return FetchResult(
            url=url,
            error=f"{type(exc).__name__}: {exc}",
            duration_ms=int((time.perf_counter() - started) * 1000),
        )


async def _fetch_url(url: str) -> FetchResult:
    return await asyncio.wait_for(
        asyncio.to_thread(_fetch_url_sync, url),
        timeout=FETCH_TIMEOUT_SECONDS + 2,
    )


async def _fetch_host(host: str) -> list[FetchResult]:
    results: list[FetchResult] = []
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        last: FetchResult | None = None
        for attempt in range(1, FETCH_RETRIES + 2):
            try:
                last = await _fetch_url(url)
            except asyncio.TimeoutError:
                last = FetchResult(url=url, error=f"timed out after {FETCH_TIMEOUT_SECONDS}s")
            if last.body or last.status_code is not None or attempt > FETCH_RETRIES:
                break
            await asyncio.sleep(0.2 * attempt)
        if last:
            results.append(last)
        if last and last.body:
            break
    return results


def _body_matches(fingerprint: str, fetches: list[FetchResult]) -> bool:
    pattern = fingerprint.strip().lower()
    if not pattern or pattern == "nxdomain":
        return False
    return any(pattern in fetch.body.lower() for fetch in fetches if fetch.body)


def _status_matches(expected: int | None, asset: Asset, fetches: list[FetchResult]) -> bool:
    if expected is None:
        return False
    seen = {asset.http_status, asset.https_status}
    seen.update(fetch.status_code for fetch in fetches)
    return expected in seen


def _looks_normal_live_site(asset: Asset, fetches: list[FetchResult]) -> bool:
    statuses = {asset.http_status, asset.https_status}
    statuses.update(fetch.status_code for fetch in fetches)
    live_2xx = any(status is not None and 200 <= status < 300 for status in statuses)
    title = f"{asset.http_title or ''} {asset.https_title or ''}".strip().lower()
    generic_missing = any(
        token in title
        for token in ("not found", "no such app", "does not exist", "unavailable")
    )
    return live_2xx and bool(title) and not generic_missing


def _score_evidence(
    asset: Asset,
    match: TakeoverFingerprintMatch,
    fetches: list[FetchResult],
) -> TakeoverEvidence:
    body_matched = _body_matches(match.fingerprint, fetches)
    status_matched = _status_matches(match.http_status, asset, fetches)
    nxdomain_matched = match.nxdomain and not asset.dns_resolves
    reasons = [f"CNAME matched {match.cname_pattern} for {match.service}"]

    if body_matched:
        reasons.append("HTTP body contained the service takeover fingerprint")
    if status_matched:
        reasons.append(f"HTTP status matched expected {match.http_status}")
    if nxdomain_matched:
        reasons.append("DNS no longer resolves while CNAME points at a vulnerable service")

    confidence = "low"
    if body_matched and (status_matched or match.http_status is None):
        confidence = "high"
    elif nxdomain_matched:
        confidence = "high"
    elif body_matched or status_matched:
        confidence = "medium"
    elif _looks_normal_live_site(asset, fetches):
        confidence = "low"
        reasons.append("Live 2xx site without fingerprint evidence; possible false positive")

    return TakeoverEvidence(
        host=asset.value,
        service=match.service,
        confidence=confidence,
        cname_chain=[normalize_dns_name(value) for value in (asset.cname_chain or [])],
        cname_match=match.as_dict(),
        fingerprint_matched=body_matched,
        status_matched=status_matched,
        nxdomain_matched=nxdomain_matched,
        fetches=[
            {key: value for key, value in fetch.as_dict().items() if key != "body"}
            for fetch in fetches
        ],
        reasons=reasons,
    )


def _finding_severity(confidence: str) -> str:
    if confidence == "high":
        return "high"
    if confidence == "medium":
        return "medium"
    return "low"


async def _load_assets(target_id: int, root_domains: list[str] | None) -> list[Asset]:
    async with async_session() as session:
        assets = (
            await session.execute(
                select(Asset)
                .where(Asset.target_id == target_id)
                .where(Asset.asset_type == "subdomain")
            )
        ).scalars().all()

    candidates = [
        asset
        for asset in assets
        if asset.cname or asset.cname_chain or asset.is_takeover_candidate
    ]
    if root_domains:
        candidates = [
            asset
            for asset in candidates
            if normalize_subdomain(asset.value, root_domains) is not None
        ]
    return candidates


async def _evaluate_asset(
    asset: Asset,
    *,
    semaphore: asyncio.Semaphore,
) -> TakeoverEvidence | None:
    cnames = [asset.cname, *(asset.cname_chain or [])]
    matches = match_takeover_fingerprints(cnames, vulnerable_only=True)
    if not matches:
        return None

    best_evidence: TakeoverEvidence | None = None
    async with semaphore:
        fetches = await _fetch_host(asset.value)

    for match in matches:
        evidence = _score_evidence(asset, match, fetches)
        if best_evidence is None:
            best_evidence = evidence
            continue
        order = {"low": 0, "medium": 1, "high": 2}
        if order[evidence.confidence] > order[best_evidence.confidence]:
            best_evidence = evidence

    return best_evidence


async def _persist_evidence(
    target_id: int,
    scan_run_id: int,
    evidence_items: list[TakeoverEvidence],
) -> tuple[int, int]:
    updated = 0
    findings_created = 0
    by_host = {item.host: item for item in evidence_items}

    async with async_session() as session:
        assets = (
            await session.execute(
                select(Asset)
                .where(Asset.target_id == target_id)
                .where(Asset.asset_type == "subdomain")
                .where(Asset.value.in_(list(by_host)))
            )
        ).scalars().all()

        for asset in assets:
            evidence = by_host.get(asset.value)
            if evidence is None:
                continue
            is_candidate = evidence.confidence in {"medium", "high"}
            asset.is_takeover_candidate = is_candidate
            asset.takeover_service = evidence.service if is_candidate else asset.takeover_service
            asset.takeover_confidence = evidence.confidence
            asset.takeover_evidence = json.dumps(evidence.as_dict(), sort_keys=True)
            asset.takeover_status = "unverified" if is_candidate else "false_positive"
            updated += 1

            if not is_candidate:
                continue

            finding = (
                await session.execute(
                    select(Finding)
                    .where(Finding.target_id == target_id)
                    .where(Finding.asset_id == asset.id)
                    .where(Finding.finding_type == "takeover_candidate")
                )
            ).scalar_one_or_none()
            if not finding:
                finding = Finding(
                    target_id=target_id,
                    asset_id=asset.id,
                    scan_run_id=scan_run_id,
                    finding_type="takeover_candidate",
                    title=f"Potential subdomain takeover: {asset.value}",
                    severity=_finding_severity(evidence.confidence),
                    confidence=evidence.confidence,
                    asset_value=asset.value,
                    is_new=True,
                )
                findings_created += 1

            finding.scan_run_id = scan_run_id
            finding.title = f"Potential subdomain takeover: {asset.value}"
            finding.description = (
                f"{asset.value} points at {evidence.service} and matched defensive "
                "takeover heuristics. No claiming or exploitation was attempted."
            )
            finding.severity = _finding_severity(evidence.confidence)
            finding.confidence = evidence.confidence
            finding.asset_value = asset.value
            finding.evidence = evidence.as_dict()
            finding.reproduction_steps = [
                f"Review DNS CNAME chain for {asset.value}.",
                "Verify the referenced service ownership state using the linked evidence.",
                "Remediate by removing the dangling DNS record or reclaiming it through an authorized owner workflow.",
            ]
            finding.status = "open"
            session.add(finding)

        target = await session.get(Target, target_id)
        if target:
            finding_count = await session.execute(
                select(func.count(Finding.id)).where(Finding.target_id == target_id)
            ).scalar_one()
            open_finding_count = await session.execute(
                select(func.count(Finding.id))
                .where(Finding.target_id == target_id)
                .where(Finding.status == "open")
            ).scalar_one()
            target.finding_count = int(finding_count)
            target.open_finding_count = int(open_finding_count)

        await session.commit()

    return updated, findings_created


def _summarize(evidence_items: list[TakeoverEvidence]) -> dict[str, Any]:
    by_confidence: dict[str, int] = {}
    by_service: dict[str, int] = {}
    for evidence in evidence_items:
        by_confidence[evidence.confidence] = by_confidence.get(evidence.confidence, 0) + 1
        by_service[evidence.service] = by_service.get(evidence.service, 0) + 1
    return {
        "evaluated": len(evidence_items),
        "candidates": sum(1 for item in evidence_items if item.confidence in {"medium", "high"}),
        "false_positive_reduced": sum(1 for item in evidence_items if item.confidence == "low"),
        "by_confidence": dict(sorted(by_confidence.items())),
        "by_service": dict(sorted(by_service.items())),
    }


def _write_evidence_artifact(
    artifacts_dir: str | None,
    evidence_items: list[TakeoverEvidence],
) -> None:
    if artifacts_dir is None:
        return
    base = Path(artifacts_dir)
    phase_dir = base if base.name == "takeover" else base / "takeover"
    try:
        phase_dir.mkdir(parents=True, exist_ok=True)
        payload = "\n".join(
            json.dumps(item.as_dict(), sort_keys=True) for item in evidence_items
        )
        (phase_dir / "takeover_evidence.jsonl").write_text(payload, encoding="utf-8")
    except Exception as exc:
        log.warning(
            "takeover_evidence_artifact_failed",
            path=str(phase_dir),
            error=str(exc),
            error_type=type(exc).__name__,
        )


async def run_takeover_phase(
    target_id: int,
    scan_run_id: int,
    root_domains: list[str] | None = None,
    artifacts_dir: str | None = None,
) -> dict[str, Any]:
    await set_phase_status(scan_run_id, "takeover", "running")

    fingerprints = load_takeover_fingerprints()
    if not fingerprints:
        summary = {"evaluated": 0, "candidates": 0, "error": "no fingerprints available"}
        await set_phase_status(
            scan_run_id,
            "takeover",
            "skipped",
            items_processed=0,
            items_total=0,
            result_summary=summary,
            error_message=summary["error"],
        )
        return {"results": [], **summary}

    assets = await _load_assets(target_id, root_domains)
    if not assets:
        summary = {"evaluated": 0, "candidates": 0}
        await set_phase_status(
            scan_run_id,
            "takeover",
            "skipped",
            items_processed=0,
            items_total=0,
            result_summary=summary,
            error_message="no CNAME-bearing assets available for takeover checks",
        )
        return {"results": [], **summary}

    semaphore = asyncio.Semaphore(CONCURRENCY)
    evidence_items = [
        evidence
        for evidence in await asyncio.gather(
            *(_evaluate_asset(asset, semaphore=semaphore) for asset in assets)
        )
        if evidence is not None
    ]
    _write_evidence_artifact(artifacts_dir, evidence_items)

    updated, findings_created = await _persist_evidence(
        target_id,
        scan_run_id,
        evidence_items,
    ) if evidence_items else (0, 0)

    summary = {
        **_summarize(evidence_items),
        "assets_total": len(assets),
        "fingerprints_loaded": len(fingerprints),
        "assets_updated": updated,
        "findings_created": findings_created,
    }
    await set_phase_status(
        scan_run_id,
        "takeover",
        "complete",
        items_processed=len(evidence_items),
        items_total=len(assets),
        result_summary=summary,
    )

    log.info(
        "takeover_phase_complete",
        target_id=target_id,
        scan_run_id=scan_run_id,
        assets=len(assets),
        candidates=summary["candidates"],
        findings_created=findings_created,
    )
    return {"results": [item.as_dict() for item in evidence_items], **summary}
