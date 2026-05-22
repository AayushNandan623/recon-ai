# RECONAI — PHASE IMPLEMENTATIONS & FRONTEND SPEC
# Covers: DNS phase, HTTP phase, scoring, tagging, change detection,
#         frontend components, Alembic setup, complete build checklist

---

## DNS ENRICHMENT PHASE

```python
# recon/phases/dns.py

import asyncio
import json
import time
import structlog
from datetime import datetime

from db.session import async_session
from db.models import Asset, AssetSnapshot
from sqlalchemy import select, update
from recon.capabilities import registry
from recon.cloud_detect import detect_cloud_provider
from recon.parser_utils import parse_jsonl_safely
from recon.progress import phase_started, phase_done, pub_progress
from recon.storage.artifacts import write_artifact, artifact_path

log = structlog.get_logger()

DNSX_BATCH_SIZE = 500      # subdomains per dnsx invocation
DNSX_RATE_LIMIT = 500      # queries per second — lower on shared VPS
DNSX_TIMEOUT    = 300      # seconds per batch


async def run_dns_phase(
    target_id: int,
    scan_run_id: int,
    root_domains: list[str],
    artifacts_dir: str,
) -> dict:
    """
    Enrich all assets with DNS data using dnsx.
    Creates an AssetSnapshot for each asset (used for change detection).

    If dnsx binary is missing: phase marked failed, scan continues.
    If individual batch fails: logged, other batches continue.
    """
    await phase_started(scan_run_id, "dns")

    if not registry.available("binary.dnsx"):
        raise RuntimeError("dnsx binary not available — install via: go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest")

    # Load all assets for this target (all types, all statuses)
    async with async_session() as session:
        rows = (await session.execute(
            select(Asset).where(Asset.target_id == target_id)
        )).scalars().all()

    if not rows:
        return {"enriched": 0, "batches": 0, "errors": 0}

    subdomains = [r.value for r in rows if r.asset_type == "subdomain"]
    asset_map  = {r.value: r for r in rows}

    # Split into batches
    batches = [subdomains[i:i+DNSX_BATCH_SIZE] for i in range(0, len(subdomains), DNSX_BATCH_SIZE)]
    total   = len(subdomains)
    processed = 0
    error_count = 0
    all_raw = []

    for batch_num, batch in enumerate(batches, 1):
        try:
            raw_output = await _run_dnsx_batch(batch, scan_run_id)
            all_raw.append(raw_output)

            findings = parse_jsonl_safely(raw_output, _parse_dnsx_line, "dnsx", scan_run_id)
            await _update_assets(findings, asset_map, scan_run_id)

            processed += len(batch)
            await pub_progress(scan_run_id, "dns", processed, total,
                f"DNS enriched {processed}/{total}")

        except Exception as e:
            error_count += 1
            log.warning("dns_batch_failed",
                batch=batch_num,
                batch_size=len(batch),
                error=str(e),
                scan_run_id=scan_run_id,
            )

    # Save combined raw output
    write_artifact(
        artifact_path(artifacts_dir, "dns", "dnsx.jsonl"),
        "\n".join(all_raw),
        scan_run_id,
    )

    # Create snapshots for all assets (even ones dnsx didn't return — mark not resolved)
    await _create_snapshots(list(asset_map.values()), scan_run_id)

    result = {
        "enriched": processed - (error_count * DNSX_BATCH_SIZE),
        "batches": len(batches),
        "errors": error_count,
    }
    await phase_done(scan_run_id, "dns", result)
    return result


async def _run_dnsx_batch(subdomains: list[str], scan_run_id: int) -> str:
    input_data = "\n".join(subdomains).encode()
    proc = await asyncio.create_subprocess_exec(
        "dnsx",
        "-resp",
        "-a", "-aaaa", "-cname", "-mx", "-ns", "-txt",
        "-json",
        "-silent",
        "-retry", "2",
        "-rate-limit", str(DNSX_RATE_LIMIT),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    stdout, _ = await asyncio.wait_for(
        proc.communicate(input=input_data),
        timeout=DNSX_TIMEOUT,
    )
    return stdout.decode(errors="replace")


def _parse_dnsx_line(d: dict) -> dict | None:
    """Parse one dnsx JSON line into normalized dict. Returns None to skip."""
    host = d.get("host", "")
    if not host:
        return None

    a_records    = d.get("a",     []) or []
    aaaa_records = d.get("aaaa",  []) or []
    cname_list   = d.get("cname", []) or []
    mx_records   = d.get("mx",    []) or []
    ns_records   = d.get("ns",    []) or []
    txt_records  = d.get("txt",   []) or []

    # CNAME: take the last entry in the chain (final CNAME target)
    cname = cname_list[-1] if cname_list else ""
    # Strip trailing dot (DNS artifact)
    cname = cname.rstrip(".")

    cloud_provider = detect_cloud_provider(a_records, cname, host)

    return {
        "host":          host,
        "a_records":     [r.rstrip(".") for r in a_records],
        "aaaa_records":  [r.rstrip(".") for r in aaaa_records],
        "cname":         cname,
        "cname_chain":   [r.rstrip(".") for r in cname_list],
        "mx_records":    [r.rstrip(".") for r in mx_records],
        "ns_records":    [r.rstrip(".") for r in ns_records],
        "txt_records":   txt_records,
        "dns_resolves":  bool(a_records or aaaa_records or cname),
        "cloud_provider": cloud_provider,
    }


async def _update_assets(findings: list[dict], asset_map: dict, scan_run_id: int) -> None:
    async with async_session() as session:
        for f in findings:
            asset = asset_map.get(f["host"])
            if not asset:
                continue
            db_asset = await session.get(Asset, asset.id)
            db_asset.a_records     = f["a_records"]
            db_asset.aaaa_records  = f["aaaa_records"]
            db_asset.cname         = f["cname"]
            db_asset.cname_chain   = f["cname_chain"]
            db_asset.mx_records    = f["mx_records"]
            db_asset.ns_records    = f["ns_records"]
            db_asset.txt_records   = f["txt_records"]
            db_asset.dns_resolves  = f["dns_resolves"]
            db_asset.cloud_provider = f["cloud_provider"]
            db_asset.is_alive      = f["dns_resolves"]
            db_asset.last_seen     = datetime.utcnow()
            db_asset.last_scan_id  = scan_run_id
            session.add(db_asset)
        await session.commit()


async def _create_snapshots(assets: list[Asset], scan_run_id: int) -> None:
    """One snapshot per asset per scan — append only, used for change detection."""
    async with async_session() as session:
        for asset in assets:
            snap = AssetSnapshot(
                asset_id        = asset.id,
                scan_run_id     = scan_run_id,
                is_alive        = asset.is_alive,
                a_records       = asset.a_records or [],
                cname           = asset.cname or "",
                http_status     = asset.http_status,
                https_status    = asset.https_status,
                http_title      = asset.http_title or "",
                technologies    = asset.technologies or [],
                is_takeover_candidate = asset.is_takeover_candidate,
                cloud_provider  = asset.cloud_provider or "",
                response_hash   = asset.response_hash or "",
            )
            session.add(snap)
        await session.commit()
```

---

## HTTP PROBING PHASE

```python
# recon/phases/http.py

import asyncio
import hashlib
import json
import structlog
from datetime import datetime

from db.session import async_session
from db.models import Asset
from sqlalchemy import select
from recon.capabilities import registry
from recon.parser_utils import parse_jsonl_safely
from recon.progress import phase_started, phase_done, pub_progress
from recon.storage.artifacts import write_artifact, artifact_path

log = structlog.get_logger()

HTTPX_BATCH_SIZE = 200
HTTPX_RATE_LIMIT = 100
HTTPX_THREADS    = 100
HTTPX_TIMEOUT    = 600   # per batch

# Patterns for panel detection — checked against subdomain + title
ADMIN_PATTERNS = [
    "admin", "administrator", "panel", "dashboard",
    "portal", "console", "manage", "management",
    "cp", "control", "wp-admin", "wp-login",
]
LOGIN_PATTERNS = [
    "login", "signin", "sign-in", "sign_in",
    "auth", "sso", "oauth", "authenticate", "session",
    "logon", "log-in",
]


async def run_http_phase(
    target_id: int,
    scan_run_id: int,
    root_domains: list[str],
    artifacts_dir: str,
) -> dict:
    """
    HTTP probe all alive subdomains.
    Updates assets with status codes, titles, tech stack, panel flags.
    """
    await phase_started(scan_run_id, "http")

    if not registry.available("binary.httpx"):
        raise RuntimeError("httpx binary not available")

    async with async_session() as session:
        alive_assets = (await session.execute(
            select(Asset)
            .where(Asset.target_id == target_id)
            .where(Asset.dns_resolves == True)  # noqa: E712
            .where(Asset.asset_type == "subdomain")
        )).scalars().all()

    if not alive_assets:
        return {"probed": 0, "alive_http": 0}

    subdomains = [a.value for a in alive_assets]
    asset_map  = {a.value: a for a in alive_assets}
    batches    = [subdomains[i:i+HTTPX_BATCH_SIZE] for i in range(0, len(subdomains), HTTPX_BATCH_SIZE)]
    total      = len(subdomains)
    processed  = 0
    alive_http = 0
    all_raw    = []

    for batch_num, batch in enumerate(batches, 1):
        try:
            raw = await _run_httpx_batch(batch)
            all_raw.append(raw)
            findings = parse_jsonl_safely(raw, _parse_httpx_line, "httpx", scan_run_id)
            count = await _update_assets(findings, asset_map, scan_run_id)
            alive_http += count
            processed  += len(batch)
            await pub_progress(scan_run_id, "http", processed, total,
                f"HTTP probed {processed}/{total}")
        except Exception as e:
            log.warning("http_batch_failed",
                batch=batch_num, error=str(e), scan_run_id=scan_run_id)

    write_artifact(
        artifact_path(artifacts_dir, "http", "httpx.jsonl"),
        "\n".join(all_raw),
        scan_run_id,
    )

    result = {"probed": processed, "alive_http": alive_http}
    await phase_done(scan_run_id, "http", result)
    return result


async def _run_httpx_batch(subdomains: list[str]) -> str:
    input_data = "\n".join(subdomains).encode()
    proc = await asyncio.create_subprocess_exec(
        "httpx",
        "-json", "-silent",
        "-title", "-status-code",
        "-tech-detect", "-web-server",
        "-follow-redirects", "-max-redirects", "5",
        "-timeout", "10",
        "-rate-limit", str(HTTPX_RATE_LIMIT),
        "-threads", str(HTTPX_THREADS),
        "-no-color",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    stdout, _ = await asyncio.wait_for(
        proc.communicate(input=input_data),
        timeout=HTTPX_TIMEOUT,
    )
    return stdout.decode(errors="replace")


def _parse_httpx_line(d: dict) -> dict | None:
    host = d.get("input", "").replace("https://", "").replace("http://", "").split("/")[0]
    if not host:
        return None

    scheme    = d.get("scheme", "http")
    status    = d.get("status-code", 0)
    title     = (d.get("title", "") or "").strip()
    tech      = d.get("tech", []) or []
    server    = d.get("webserver", "") or ""
    url       = d.get("url", "") or ""
    body      = d.get("body", "") or ""
    redirects = d.get("chains", []) or []

    # Compute response hash for content change detection
    response_hash = hashlib.sha256(body[:8192].encode()).hexdigest() if body else ""

    # Panel detection — check subdomain value and page title
    combined_lower = f"{host} {title} {url}".lower()
    has_admin = any(p in combined_lower for p in ADMIN_PATTERNS)
    has_login = any(p in combined_lower for p in LOGIN_PATTERNS)

    return {
        "host":           host,
        "scheme":         scheme,
        "status":         status,
        "title":          title,
        "technologies":   [t.strip() for t in tech if t],
        "server":         server,
        "url":            url,
        "redirect_chain": [r.get("url", "") for r in redirects if r.get("url")],
        "response_hash":  response_hash,
        "has_admin_panel": has_admin,
        "has_login_panel": has_login,
    }


async def _update_assets(findings: list[dict], asset_map: dict, scan_run_id: int) -> int:
    alive_count = 0
    async with async_session() as session:
        for f in findings:
            asset = asset_map.get(f["host"])
            if not asset:
                continue
            db_asset = await session.get(Asset, asset.id)
            if f["scheme"] == "https":
                db_asset.https_status = f["status"]
                db_asset.https_title  = f["title"]
            else:
                db_asset.http_status  = f["status"]
                db_asset.http_title   = f["title"]

            db_asset.http_server      = f["server"]
            db_asset.technologies     = f["technologies"]
            db_asset.redirect_chain   = f["redirect_chain"]
            db_asset.response_hash    = f["response_hash"]
            db_asset.has_admin_panel  = f["has_admin_panel"]
            db_asset.has_login_panel  = f["has_login_panel"]
            db_asset.is_alive         = f["status"] > 0

            if db_asset.is_alive:
                alive_count += 1

            session.add(db_asset)
        await session.commit()
    return alive_count
```

---

## TAGGING PHASE

```python
# recon/phases/tagging.py

import re
import structlog
from db.session import async_session
from db.models import Asset
from sqlalchemy import select

log = structlog.get_logger()

# Rules: list of (patterns_to_match, tag_to_apply)
# Checked against: subdomain value + http_title (lowercased, combined)
TAG_RULES: list[tuple[list[str], str]] = [
    (["admin", "administrator", "panel", "dashboard",
      "portal", "console", "controlpanel", "cp"],    "admin"),
    (["staging", "stage", "stg", "uat", "preprod",
      "pre-prod", "pre_prod"],                        "staging"),
    (["dev", "develop", "development", "sandbox",
      "local", "devenv"],                             "dev"),
    (["test", "testing", "tst", "demo", "poc",
      "proof", "trial"],                              "test"),
    (["api", "rest", "graphql", "gql", "rpc",
      "gateway", "endpoint"],                         "api"),
    (["auth", "login", "signin", "sso", "oauth",
      "idp", "identity", "iam", "saml", "okta"],      "auth"),
    (["backup", "bkp", "bak", "old", "legacy",
      "archive", "retired", "deprecated"],             "legacy"),
    (["internal", "intranet", "corp", "vpn",
      "private", "intra"],                             "internal"),
    (["mail", "smtp", "imap", "pop3", "mx",
      "webmail", "exchange"],                          "mail"),
    (["ftp", "sftp", "ftps", "files", "upload",
      "transfer"],                                     "ftp"),
    (["git", "gitlab", "github", "bitbucket",
      "svn", "repo", "code"],                          "vcs"),
    (["jenkins", "ci", "cd", "build", "deploy",
      "pipeline", "travis", "circleci"],               "cicd"),
    (["wordpress", "wp", "drupal", "joomla",
      "magento", "shopify", "woocommerce"],             "cms"),
    (["monitor", "grafana", "kibana", "prometheus",
      "metrics", "logs", "splunk", "datadog"],          "monitoring"),
    (["support", "help", "ticket", "jira",
      "service", "desk", "zendesk"],                    "support"),
    (["s3", "blob", "storage", "bucket", "cdn",
      "static", "assets", "media", "files"],            "storage"),
    (["vpn", "remote", "citrix", "rdp",
      "bastion", "jump"],                               "remote_access"),
    (["db", "database", "mysql", "postgres", "redis",
      "mongo", "elastic", "sql"],                       "database"),
]


async def run_tagging_phase(
    target_id: int,
    scan_run_id: int,
    root_domains: list[str],
    artifacts_dir: str,
) -> dict:
    """
    Apply rule-based tags to all assets.
    Pure Python — no binaries, no API calls, never fails.
    Tags written to asset.tags array.
    Takeover candidates always get "takeover" tag.
    """
    async with async_session() as session:
        assets = (await session.execute(
            select(Asset).where(Asset.target_id == target_id)
        )).scalars().all()

    tagged_count = 0
    async with async_session() as session:
        for asset in assets:
            tags = _compute_tags(asset)
            db_asset = await session.get(Asset, asset.id)
            db_asset.tags = tags
            session.add(db_asset)
            if tags:
                tagged_count += 1
        await session.commit()

    return {"assets_processed": len(assets), "assets_tagged": tagged_count}


def _compute_tags(asset: Asset) -> list[str]:
    """Compute tags for a single asset. Deterministic, no side effects."""
    combined = " ".join([
        asset.value or "",
        asset.http_title or "",
        asset.https_title or "",
        " ".join(asset.technologies or []),
    ]).lower()

    tags = set()

    for patterns, tag in TAG_RULES:
        if any(re.search(r'\b' + re.escape(p) + r'\b', combined) or p in combined
               for p in patterns):
            tags.add(tag)

    # Special cases — from asset flags directly
    if asset.is_takeover_candidate:
        tags.add("takeover")
    if asset.is_new:
        tags.add("new")
    if asset.has_admin_panel:
        tags.add("admin")
    if asset.has_login_panel:
        tags.add("auth")
    if asset.cloud_provider:
        tags.add(f"cloud:{asset.cloud_provider}")

    return sorted(tags)
```

---

## SCORING PHASE

```python
# recon/phases/scoring.py

import structlog
from db.session import async_session
from db.models import Asset
from sqlalchemy import select

log = structlog.get_logger()


async def run_scoring_phase(
    target_id: int,
    scan_run_id: int,
    root_domains: list[str],
    artifacts_dir: str,
) -> dict:
    """
    Heuristic interest scoring for all assets.
    No LLM. No network calls. Pure arithmetic on asset fields.
    Scores written to asset.interest_score (0–100).
    """
    async with async_session() as session:
        assets = (await session.execute(
            select(Asset).where(Asset.target_id == target_id)
        )).scalars().all()

    async with async_session() as session:
        for asset in assets:
            score = _compute_score(asset)
            db_asset = await session.get(Asset, asset.id)
            db_asset.interest_score = score
            session.add(db_asset)
        await session.commit()

    scored = len(assets)
    high   = sum(1 for a in assets if _compute_score(a) >= 60)
    return {"assets_scored": scored, "high_interest": high}


def _compute_score(asset: Asset) -> int:
    """
    Heuristic interest score. Higher = more worth investigating.
    All rules are additive. Result clamped to 0–100.
    """
    score = 0
    tags  = set(asset.tags or [])

    # Highest signal — takeover candidates always interesting
    if asset.is_takeover_candidate:
        confidence_bonus = {"high": 50, "medium": 40, "low": 25}.get(
            asset.takeover_confidence or "low", 25
        )
        score += confidence_bonus

    # Panels — often lead to interesting findings
    if "admin" in tags:
        score += 30
    if "auth" in tags:
        score += 25

    # Environments with looser security
    if "staging" in tags or "dev" in tags or "test" in tags:
        score += 20

    # Old/forgotten assets
    if "legacy" in tags:
        score += 15

    # Internal-facing (if exposed externally = interesting)
    if "internal" in tags:
        score += 20

    # CI/CD, VCS, monitoring — high-value targets
    if "cicd" in tags or "vcs" in tags:
        score += 20
    if "monitoring" in tags:
        score += 10

    # First time seeing this asset
    if asset.is_new:
        score += 15

    # Found by many independent sources = more confidence it's real
    source_count = asset.source_count or len(asset.sources or [])
    if source_count >= 4:
        score += 15
    elif source_count >= 2:
        score += 8

    # Cloud infrastructure — interesting to understand attack surface
    if asset.cloud_provider in ("aws", "azure", "gcp"):
        score += 10

    # Has CNAME — always worth understanding what it points to
    if asset.cname:
        score += 8

    # HTTP alive and responding
    http_status = asset.http_status or asset.https_status
    if http_status and 200 <= http_status < 300:
        score += 5
    elif http_status and 300 <= http_status < 400:
        score += 2

    # CMS — often has known vulnerabilities
    if "cms" in tags:
        score += 10

    # Remote access — very interesting if public
    if "remote_access" in tags:
        score += 15

    # Database-related — should never be public-facing
    if "database" in tags:
        score += 20

    # Deductions — boring or dead
    if not asset.is_alive:
        score -= 20
    if http_status == 404 and not asset.cname:
        score -= 10
    if http_status in (301, 302) and "admin" not in tags:
        score -= 5

    return max(0, min(100, score))
```

---

## CHANGE DETECTION

```python
# recon/change_detect.py

import structlog
from datetime import datetime
from db.session import async_session
from db.models import Asset, AssetSnapshot, Finding
from sqlalchemy import select

log = structlog.get_logger()

# Which changes create a Finding (not just update the asset)
FINDING_WORTHY_CHANGES = {
    "became_takeover_candidate": ("critical", "Subdomain became a takeover candidate"),
    "cname_changed":             ("medium",   "CNAME record changed"),
    "cloud_provider_changed":    ("medium",   "Cloud provider changed — infrastructure moved"),
    "came_alive":                ("low",      "Previously dead subdomain is now alive"),
    "went_dead":                 ("info",     "Subdomain no longer resolving"),
    "content_changed":           ("low",      "Response content changed"),
    "new_tech_detected":         ("low",      "New technology detected in HTTP response"),
    "became_admin_panel":        ("high",     "Subdomain now shows admin/control panel"),
}


async def detect_all_changes(target_id: int, scan_run_id: int) -> int:
    """
    Compare current scan snapshots with previous scan snapshots.
    Creates Finding records for significant changes.
    Returns count of changes found.
    """
    async with async_session() as session:
        assets = (await session.execute(
            select(Asset).where(Asset.target_id == target_id)
        )).scalars().all()

    total_changes = 0
    for asset in assets:
        changes = await _detect_asset_changes(asset, scan_run_id)
        total_changes += len(changes)

    return total_changes


async def _detect_asset_changes(asset: Asset, current_scan_id: int) -> list[str]:
    """
    Compare current snapshot with most recent previous snapshot.
    Returns list of change type strings.
    Creates Finding records for significant changes.
    """
    async with async_session() as session:
        # Current snapshot (just created in this scan)
        current = (await session.execute(
            select(AssetSnapshot)
            .where(AssetSnapshot.asset_id == asset.id)
            .where(AssetSnapshot.scan_run_id == current_scan_id)
        )).scalar_one_or_none()

        if not current:
            return []

        # Most recent previous snapshot (different scan)
        previous = (await session.execute(
            select(AssetSnapshot)
            .where(AssetSnapshot.asset_id == asset.id)
            .where(AssetSnapshot.scan_run_id != current_scan_id)
            .order_by(AssetSnapshot.created_at.desc())
        )).scalars().first()

    if not previous:
        return []  # First scan — no history to diff

    changes = []

    if current.is_alive and not previous.is_alive:
        changes.append("came_alive")

    if not current.is_alive and previous.is_alive:
        changes.append("went_dead")

    if current.cname != previous.cname and (current.cname or previous.cname):
        changes.append("cname_changed")

    if (current.cloud_provider != previous.cloud_provider
            and current.cloud_provider and previous.cloud_provider):
        changes.append("cloud_provider_changed")

    if current.is_takeover_candidate and not previous.is_takeover_candidate:
        changes.append("became_takeover_candidate")

    if (current.response_hash and previous.response_hash
            and current.response_hash != previous.response_hash):
        changes.append("content_changed")

    if (set(current.technologies or []) - set(previous.technologies or [])):
        changes.append("new_tech_detected")

    # Check if HTTP title now suggests admin panel
    curr_title_lower = (current.http_title or "").lower()
    prev_has_admin   = any(p in (previous.http_title or "").lower()
                           for p in ["admin", "panel", "dashboard"])
    curr_has_admin   = any(p in curr_title_lower
                           for p in ["admin", "panel", "dashboard"])
    if curr_has_admin and not prev_has_admin:
        changes.append("became_admin_panel")

    # Create findings for significant changes
    for change_type in changes:
        if change_type in FINDING_WORTHY_CHANGES:
            severity, title = FINDING_WORTHY_CHANGES[change_type]
            await _upsert_change_finding(
                asset, change_type, title, severity,
                current, previous, current_scan_id,
            )

    return changes


async def _upsert_change_finding(
    asset: Asset,
    change_type: str,
    title: str,
    severity: str,
    current: AssetSnapshot,
    previous: AssetSnapshot,
    scan_run_id: int,
) -> None:
    """
    Create or update a finding for a detected change.
    Uses (asset_id, finding_type) as upsert key — avoids duplicate findings
    for the same change across multiple scans.
    """
    import json as _json
    evidence = {
        "previous_scan_id": previous.scan_run_id,
        "current_scan_id":  current.scan_run_id,
        "previous": {
            "cname":         previous.cname,
            "cloud_provider": previous.cloud_provider,
            "http_status":   previous.http_status,
            "http_title":    previous.http_title,
            "is_alive":      previous.is_alive,
            "technologies":  previous.technologies,
        },
        "current": {
            "cname":         current.cname,
            "cloud_provider": current.cloud_provider,
            "http_status":   current.http_status,
            "http_title":    current.http_title,
            "is_alive":      current.is_alive,
            "technologies":  current.technologies,
        },
    }

    async with async_session() as session:
        existing = (await session.execute(
            select(Finding)
            .where(Finding.asset_id == asset.id)
            .where(Finding.finding_type == change_type)
        )).scalar_one_or_none()

        if existing:
            existing.evidence    = evidence
            existing.updated_at  = datetime.utcnow()
            existing.scan_run_id = scan_run_id
            existing.status      = "open"
            session.add(existing)
        else:
            finding = Finding(
                target_id    = asset.target_id,
                asset_id     = asset.id,
                scan_run_id  = scan_run_id,
                finding_type = change_type,
                title        = f"{title}: {asset.value}",
                description  = f"Detected change on {asset.value}",
                severity     = severity,
                confidence   = "high",
                asset_value  = asset.value,
                evidence     = evidence,
                is_new       = True,
            )
            session.add(finding)
        await session.commit()
```

---

## DATABASE SETUP (ALEMBIC)

```python
# db/session.py

from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import DeclarativeBase
from config import settings
from contextlib import asynccontextmanager

engine = create_async_engine(
    settings.database_url,
    echo=False,          # set True for SQL debug logging
    pool_size=10,
    max_overflow=20,
    pool_pre_ping=True,  # verify connections before use
)

AsyncSessionFactory = async_sessionmaker(
    bind=engine,
    expire_on_commit=False,
    class_=AsyncSession,
)


@asynccontextmanager
async def async_session():
    async with AsyncSessionFactory() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise


class Base(DeclarativeBase):
    pass
```

```bash
# Alembic setup commands (run once)
alembic init db/migrations
# Edit alembic.ini: sqlalchemy.url = leave empty (we override in env.py)
# Edit db/migrations/env.py to use async engine + import Base from db.models

# Create first migration
alembic revision --autogenerate -m "initial_schema"
alembic upgrade head
```

```python
# db/migrations/env.py — key additions (agent must implement this correctly)

# Import Base and all models so autogenerate sees them
from db.models import Base, Target, ScanRun, ScanPhase, Asset, AssetSnapshot, Finding  # noqa: F401
from config import settings

# Use synchronous URL for Alembic (replace asyncpg with psycopg2 for migrations)
def get_sync_url():
    return settings.database_url.replace("postgresql+asyncpg://", "postgresql://")

# In run_migrations_online():
connectable = create_engine(get_sync_url())
```

---

## FRONTEND COMPONENT SPECIFICATIONS

### types.ts — complete type definitions
```typescript
// frontend/src/types.ts

export type ScanStatus    = "queued" | "running" | "complete" | "partial_success" | "failed"
export type PhaseStatus   = "pending" | "running" | "complete" | "failed" | "skipped"
export type Severity      = "info" | "low" | "medium" | "high" | "critical"
export type Confidence    = "low" | "medium" | "high"
export type TakeoverStatus = "unverified" | "confirmed" | "false_positive" | "reported"

export interface Target {
  id: number
  name: string
  root_domains: string[]
  program_url: string
  notes: string
  status: "active" | "paused" | "archived"
  scan_interval_hours: number
  last_scanned_at: string | null
  asset_count: number
  alive_count: number
  finding_count: number
  open_finding_count: number
}

export interface ScanRun {
  id: number
  target_id: number
  created_at: string
  completed_at: string | null
  triggered_by: "manual" | "scheduled"
  status: ScanStatus
  current_phase: string
  error_message: string | null
  subdomains_found: number
  assets_new: number
  assets_changed: number
  assets_gone: number
  findings_created: number
  ai_summary: string | null
  phases: ScanPhase[]
}

export interface ScanPhase {
  phase_name: string
  status: PhaseStatus
  started_at: string | null
  completed_at: string | null
  items_processed: number
  items_total: number
  error_message: string | null
  result_summary: Record<string, unknown> | null
}

export interface Asset {
  id: number
  target_id: number
  first_seen: string
  last_seen: string
  asset_type: string
  value: string
  is_alive: boolean
  is_new: boolean
  a_records: string[]
  aaaa_records: string[]
  cname: string
  cname_chain: string[]
  mx_records: string[]
  ns_records: string[]
  txt_records: string[]
  dns_resolves: boolean
  asn: string
  asn_org: string
  cloud_provider: string
  http_status: number | null
  https_status: number | null
  http_title: string
  https_title: string
  http_server: string
  technologies: string[]
  redirect_chain: string[]
  has_login_panel: boolean
  has_admin_panel: boolean
  is_takeover_candidate: boolean
  takeover_service: string
  takeover_confidence: Confidence | null
  takeover_evidence: string
  takeover_status: TakeoverStatus
  tags: string[]
  interest_score: number
  ai_priority_score: number | null
  sources: string[]
  source_count: number
}

export interface Finding {
  id: number
  target_id: number
  asset_id: number
  scan_run_id: number
  created_at: string
  updated_at: string
  finding_type: string
  title: string
  description: string
  severity: Severity
  confidence: Confidence
  asset_value: string
  evidence: Record<string, unknown>
  reproduction_steps: string[]
  ai_explanation: string | null
  ai_priority_score: number | null
  ai_bounty_likelihood: string | null
  ai_suggested_action: string | null
  status: "open" | "investigating" | "false_positive" | "resolved" | "reported"
  notes: string
  is_new: boolean
}

// WebSocket / SSE event types
export type ScanEvent =
  | { type: "connected";       scan_run_id: number }
  | { type: "progress";        phase: string; processed: number; total: number; message: string; pct: number }
  | { type: "phase_start";     phase: string }
  | { type: "phase_complete";  phase: string; count?: number; duration_s?: number }
  | { type: "finding";         finding_id: number; title: string; severity: Severity }
  | { type: "error";           phase: string; error: string }
  | { type: "done";            summary: string }

export interface CapabilityInfo {
  available: boolean
  reason: string
}

export interface HealthResponse {
  status: "healthy" | "degraded"
  capabilities: Record<string, CapabilityInfo>
  active_sources: string[]
  missing_optional: string[]
}
```

### useSSE.ts — SSE hook
```typescript
// frontend/src/hooks/useSSE.ts

import { useEffect, useCallback } from "react"
import { useSetAtom } from "jotai"  // or zustand — agent's choice
import { ScanEvent } from "../types"

export function useSSE(
  scanRunId: number | null,
  onEvent: (event: ScanEvent) => void,
) {
  useEffect(() => {
    if (!scanRunId) return

    const url = `${import.meta.env.VITE_API_URL}/api/v1/scans/${scanRunId}/stream`
    const es   = new EventSource(url)

    es.onmessage = (e) => {
      try {
        const event: ScanEvent = JSON.parse(e.data)
        onEvent(event)
      } catch {
        // ignore malformed event
      }
    }

    es.onerror = () => {
      // EventSource reconnects automatically — no action needed
    }

    return () => es.close()
  }, [scanRunId, onEvent])
}
```

### ScanProgress component spec
```
Component: ScanProgress
File: frontend/src/components/ScanProgress.tsx
Props: { scanRunId: number; onComplete: () => void }

Behavior:
- Connects to SSE endpoint
- Shows phase steps in a horizontal row:
    [Subdomain] → [DNS] → [HTTP] → [Takeover] → [Tagging] → [Scoring] → [AI]
  Each step: icon + name + status (pending/running/complete/failed/skipped)
  Running phase: animated pulse ring
  Complete: green check
  Failed: red X + hoverable tooltip with error
  Skipped: grey slash + hoverable tooltip with reason

- Below phase row: progress bar for current phase
    "DNS enrichment — 3,421 / 8,473 (40%)"

- Below progress: scrolling log of last 20 events
    monospace font, dark background
    Green for complete, yellow for progress, red for error
    Auto-scrolls to bottom

- When "done" event received:
    Show final summary (ai_summary if available)
    Call onComplete()
    Disconnect SSE
```

### AssetTable component spec
```
Component: AssetTable
File: frontend/src/components/AssetTable.tsx

Filter bar (sticky at top):
  Quick filters (pill buttons, multi-select):
    [All] [Alive] [Takeover] [Admin] [Staging] [Dev] [Legacy] [New]
  Dropdowns:
    Cloud: [All ▼] → aws | gcp | azure | cloudflare | ...
    Score: [All ▼] → 80+ | 60+ | 40+ | 20+
    Source: [All ▼] → subfinder | crtsh | github | chaos | ...
  Search: text input, filters by subdomain value (debounced 300ms)
  Sort: [Score ▼] → Alphabetical | First seen | Last seen

Table columns:
  Subdomain     — monospace, full value
  Score         — colored bar: red(80+) orange(60+) yellow(40+) grey(<40)
                  number shown on hover: "72"
  Status        — green dot (alive) / red dot (dead) / grey (unknown)
  Cloud         — icon + name: ☁ AWS, ☁ GCP, ☁ Azure, or "-"
  Tech          — first 3 technologies as chips, "+N more" if more
  Tags          — colored chips (max 3 shown, +N more on hover)
                  takeover: red, admin/auth: orange, staging/dev: yellow,
                  api: blue, legacy: grey, new: green
  Last seen     — relative: "2h ago"

Row interaction:
  Click row → open AssetDetailPanel (side drawer, not navigation)
  Hover row → highlight

Pagination: load-more button or virtual scroll for large sets
```

### AssetDetailPanel component spec
```
Component: AssetDetailPanel
File: frontend/src/components/AssetDetailPanel.tsx
Props: { asset: Asset; onClose: () => void }

Layout: side drawer from right, 480px wide, scrollable

Header:
  Subdomain value (large, monospace, with copy button)
  Tags row
  Interest score badge: "Score: 72 / 100"
  [Close ×]

Section: Status
  Alive: ● Yes / ✕ No
  First seen: "3 months ago"
  Last seen: "2 hours ago"
  Sources: subfinder, crtsh, github (source chips)

Section: DNS Records
  A records: [list of IPs]
  CNAME: → prod.herokudns.com (highlighted in orange if takeover candidate)
  CNAME chain: (collapsed by default, expandable)
  NS, MX, TXT: (collapsed by default)
  Cloud: AWS / GCP / Azure / Cloudflare icon + name
  ASN: AS12345 (Fastly, Inc.)

Section: HTTP (only if http_status is set)
  HTTP status: 404 (colored by status: green 2xx, yellow 3xx, red 4xx/5xx)
  HTTPS status: (if different)
  Title: "Page Not Found"
  Server: nginx/1.18.0
  Technologies: [chip] [chip] [chip]
  Redirect chain: (collapsed, expandable)

Section: Takeover (only if is_takeover_candidate)
  HIGHLIGHTED — red left border
  Service: Heroku (with logo/icon if available)
  Confidence: HIGH (colored badge)
  Evidence: (monospace block with the fingerprint that matched)
  
  Status selector: [Unverified ▼]
    → Unverified (grey)
    → Confirmed (green)
    → False Positive (red)
    → Reported (blue)
  
  Verification steps: numbered list of read-only steps
  
  Note field: textarea for user notes (auto-saves)

Section: AI Analysis (only if ai_explanation is set)
  Explanation paragraph
  Priority score: 85/100 | Bounty likelihood: HIGH
  Suggested action: "..."
```

### FindingCard component spec
```
Component: FindingCard
File: frontend/src/components/FindingCard.tsx

Visual design:
  Left border: 4px colored by severity
    critical: red   (#ef4444)
    high: orange    (#f97316)
    medium: yellow  (#eab308)
    low: blue       (#3b82f6)
    info: grey      (#6b7280)

Content:
  Header row:
    Severity badge (colored pill)
    Type badge (e.g. "TAKEOVER" in all caps, colored by type)
    Confidence: "HIGH CONFIDENCE" in small caps
    Priority score (if available): "87/100" — right aligned

  Title: (bold, 16px)
  Asset value: monospace, link to AssetDetailPanel

  AI explanation: (if available, 2-3 sentences, grey text)
  
  Bounty likelihood (if available):
    "Bounty likelihood: HIGH" with colored indicator

  Suggested action (collapsed by default, expand on click):
    "Next step: ..."

  Verification steps (collapsed, expand on click):
    numbered list

  Footer:
    Status: [Open ▼] → Investigating | False Positive | Resolved | Reported
    Notes: (inline edit, click to expand)
    "Found: 2 hours ago"

Takeover cards get additional treatment:
  Background tint: very slight red (#fef2f2 in light, #1a0a0a in dark)
  Header badge: red "TAKEOVER CANDIDATE"
```

---

## API ROUTERS — SPEC ONLY (agent implements)

```python
# Key query patterns the agent must implement correctly:

# GET /api/v1/targets/{id}/assets
# Required filters (all optional, combinable):
#   alive: bool
#   tags: str (comma-separated, asset must have ALL listed tags)
#   cloud: str
#   is_new: bool
#   min_score: int (interest_score >= min_score)
#   source: str (source in asset.sources array)
#   sort: "interest_score" | "first_seen" | "last_seen" | "value"
#   order: "desc" | "asc"
#   search: str (ILIKE match on asset.value)
#   limit: int (default 100, max 500)
#   offset: int

# GET /api/v1/targets/{id}/findings
# Required filters:
#   status: str (comma-separated: "open,investigating")
#   finding_type: str
#   severity: str (comma-separated)
#   sort: "ai_priority_score" | "created_at" | "severity"
#   is_new: bool

# PATCH /api/v1/assets/{id}
# Allowed fields: takeover_status, notes
# NOT allowed: value, target_id, any computed field

# PATCH /api/v1/findings/{id}
# Allowed fields: status, notes
# NOT allowed: severity, finding_type, asset_id, any AI field
```

---

## COMPLETE BUILD CHECKLIST

Use this to track progress. Check off each item as it passes manual verification.

### Phase 1 — Foundation
```
[ ] docker-compose.yml — all 4 services start cleanly
[ ] db/models.py — all tables defined (Target, ScanRun, ScanPhase, Asset, AssetSnapshot, Finding, AssetRelation)
[ ] db/session.py — async engine, session factory, asynccontextmanager
[ ] Alembic configured, initial migration runs cleanly
[ ] config.py — all settings, loads from .env correctly
[ ] main.py — FastAPI app, all routers mounted
[ ] api/targets.py — CRUD works end to end
[ ] api/health.py — /api/v1/health returns capability summary
[ ] Frontend: target list page renders, create target form works
VERIFY: docker-compose up → create target → see in DB → health endpoint shows capabilities
```

### Phase 2 — First scan (single source)
```
[ ] recon/normalizer.py — normalize + deduplicate works correctly
[ ] recon/sources/crtsh.py — returns real subdomains for test domain
[ ] recon/storage/artifacts.py — write/read artifact works
[ ] recon/checkpoint.py — phase status read/write
[ ] recon/progress.py — publishes to Redis channel
[ ] api/sse.py — SSE endpoint streams from Redis
[ ] recon/phases/subdomain.py — runs crtsh only
[ ] ARQ worker setup — run_scan job enqueued + executed
[ ] api/scans.py — POST trigger creates scan_run + enqueues job
[ ] Frontend: scan button triggers scan, SSE stream shows in browser
VERIFY: scan test domain → see subdomain count increase live in browser
```

### Phase 3 — All sources + DNS + HTTP
```
[ ] recon/capabilities.py — build_registry() runs at worker startup
[ ] All source executors: subfinder, assetfinder, wayback, chaos, github
[ ] entrypoint.sh — writes subfinder provider config from env vars
[ ] recon/source_runner.py — timeout isolation works (test with slow mock)
[ ] recon/phases/dns.py — dnsx batch, asset updates, snapshot creation
[ ] recon/cloud_detect.py — correctly identifies AWS/GCP/Azure from CNAMEs
[ ] recon/phases/http.py — httpx batch, panel detection, response hash
[ ] Asset table in frontend shows DNS + HTTP data
[ ] Filtering works: alive, cloud, tags, score
[ ] Asset detail panel shows all fields
VERIFY: full scan run → assets have DNS + HTTP populated → filters work
```

### Phase 4 — Takeover + tagging + scoring
```
[ ] /app/data/fingerprints.json — present in worker container at build time
[ ] recon/fingerprints.py — load + match works correctly
[ ] recon/phases/takeover.py — detects dangling CNAMEs
[ ] recon/phases/tagging.py — tags applied correctly (spot check a few)
[ ] recon/phases/scoring.py — scores make sense (takeover = high, dead = low)
[ ] Finding records created for takeover candidates
[ ] Finding card in frontend shows correctly
[ ] Takeover status update (unverified → confirmed) persists
VERIFY: scan DVWA or testphp.vulnweb.com → findings appear with scores
```

### Phase 5 — AI + changes + reports
```
[ ] intelligence/ai.py — direct httpx to Anthropic/Gemini, JSON parsing
[ ] recon/phases/ai.py — scores findings, explains takeovers, generates summary
[ ] AI gracefully skips if no API key configured
[ ] recon/change_detect.py — diffs snapshots between scans
[ ] Change findings created on second scan
[ ] api/changes.py — change feed endpoint
[ ] api/report.py — generate + store markdown report
[ ] Frontend: AI scores on finding cards
[ ] Frontend: changes tab shows diff timeline
[ ] Frontend: report tab renders markdown
VERIFY: run two scans → changes appear → AI scores visible → report readable
```

### Phase 6 — Polish + scheduled rescans
```
[ ] ARQ cron job for periodic rescans
[ ] Scan history list in frontend
[ ] Phase breakdown visible per historical scan
[ ] partial_success status displayed with warning indicator
[ ] Health page (/health route) in frontend
[ ] Missing optional capabilities shown with setup instructions
VERIFY: scheduler triggers automatic rescan → changes tracked across time
```

---

## ENVIRONMENT QUICKSTART

```bash
# 1. Clone repo and copy env file
cp .env.example .env

# 2. Add minimum required values to .env:
#    ANTHROPIC_API_KEY=sk-ant-...   (or GEMINI_API_KEY)
#    GITHUB_TOKEN=ghp_...

# 3. Start everything
docker-compose up --build

# 4. Check capabilities
curl http://localhost:8000/api/v1/health | python3 -m json.tool

# 5. Run a first scan (safe test target)
curl -X POST http://localhost:8000/api/v1/targets \
  -H "Content-Type: application/json" \
  -d '{"name": "Test", "root_domains": ["testphp.vulnweb.com"]}'

# 6. Open browser: http://localhost:3000
```

---

## FILE READING ORDER FOR CODING AGENTS

Give files to the coding agent in this order per session:

```
Session 1 (Foundation):
  → RECONAI_V3_ARCHITECTURE.md only
  → Task: "Implement Phase 1 from BUILD CHECKLIST"

Session 2 (First scan + ARQ):
  → RECONAI_V3_ARCHITECTURE.md
  → RECONAI_V3_RESILIENCE.md
  → RECONAI_V3_IMPL_DETAILS.md (sources section only)
  → Task: "Implement Phase 2 from BUILD CHECKLIST"

Session 3 (Full pipeline):
  → RECONAI_V3_ARCHITECTURE.md
  → RECONAI_V3_RESILIENCE.md
  → RECONAI_V3_IMPL_DETAILS.md
  → This file (phases: DNS, HTTP)
  → Task: "Implement Phase 3 from BUILD CHECKLIST"

Session 4 (Takeover + scoring):
  → RECONAI_V3_ARCHITECTURE.md
  → This file (tagging, scoring, takeover sections)
  → Task: "Implement Phase 4 from BUILD CHECKLIST"

Session 5 (AI + changes):
  → RECONAI_V3_LLM_GUIDE.md
  → This file (change detection, report)
  → Task: "Implement Phase 5 from BUILD CHECKLIST"

Session 6 (Frontend):
  → This file (frontend component specs, types.ts)
  → RECONAI_V3_ARCHITECTURE.md (API contract section)
  → Task: "Implement the complete React frontend per the component specs"
```
