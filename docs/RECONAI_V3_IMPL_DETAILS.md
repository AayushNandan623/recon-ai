# RECONAI — IMPLEMENTATION DETAILS
# Covers: subfinder config, source specs, worker Dockerfile,
#         fingerprint loading, change detection, GCP deploy path

---

## SUBFINDER PROVIDER CONFIG — WRITE AT WORKER STARTUP

Subfinder accepts API keys via a YAML file at
`~/.config/subfinder/provider-config.yaml`.
This file must be written by the worker entrypoint before calling subfinder.
This is how SecurityTrails, Censys, VirusTotal, Shodan, and 25+ other
sources are activated — without writing separate source integrations.

### entrypoint.sh (runs before python worker.py)
```bash
#!/bin/bash
set -e

# Build subfinder provider config from environment variables
# Only write keys that are actually set — subfinder skips missing providers

mkdir -p ~/.config/subfinder

cat > ~/.config/subfinder/provider-config.yaml << EOF
# Generated at container startup from environment variables
$([ -n "$VIRUSTOTAL_API_KEY" ] && echo "virustotal:
  - $VIRUSTOTAL_API_KEY")
$([ -n "$SECURITYTRAILS_API_KEY" ] && echo "securitytrails:
  - $SECURITYTRAILS_API_KEY")
$([ -n "$CENSYS_API_ID" ] && [ -n "$CENSYS_API_SECRET" ] && echo "censys:
  - $CENSYS_API_ID:$CENSYS_API_SECRET")
$([ -n "$URLSCAN_API_KEY" ] && echo "urlscan:
  - $URLSCAN_API_KEY")
$([ -n "$GITHUB_TOKEN" ] && echo "github:
  - $GITHUB_TOKEN")
$([ -n "$SHODAN_KEY" ] && echo "shodan:
  - $SHODAN_KEY")
$([ -n "$CHAOS_API_KEY" ] && echo "chaos:
  - $CHAOS_API_KEY")
EOF

echo "Subfinder provider config written."

# Download latest takeover fingerprints if not already present
if [ ! -f /app/data/fingerprints.json ]; then
    echo "Downloading takeover fingerprints..."
    curl -s -o /app/data/fingerprints.json \
        https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json
    echo "Fingerprints downloaded."
fi

exec python worker.py
```

### Subfinder source executor spec
```python
# recon/sources/subfinder.py

async def run_subfinder(domain: str, artifacts_dir: str) -> list[str]:
    """
    Run subfinder binary against domain.
    Uses provider-config.yaml for multi-source aggregation.
    Returns list of discovered subdomains.
    Saves raw output to artifacts.
    """
    output_file = f"{artifacts_dir}/subfinder.txt"
    
    cmd = [
        "subfinder",
        "-d", domain,
        "-all",              # use all passive sources
        "-silent",           # no banner
        "-o", output_file,   # write to file
        "-timeout", "30",    # per-source timeout in seconds
        "-t", "10",          # threads
    ]
    
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=300)
    
    # Read from file (more reliable than stdout for large outputs)
    try:
        with open(output_file) as f:
            lines = f.read().strip().splitlines()
    except FileNotFoundError:
        lines = stdout.decode().strip().splitlines()
    
    return [line.strip() for line in lines if line.strip()]
```

---

## SOURCE SPECIFICATIONS

### crt.sh source
```python
# recon/sources/crtsh.py
# No API key needed. Rate limit: 1 request per domain per scan (returns all results).

CRTSH_URL = "https://crt.sh/?q=%.{domain}&output=json"

async def run_crtsh(domain: str, artifacts_dir: str) -> list[str]:
    """
    Query crt.sh Certificate Transparency logs.
    Often finds subdomains not in passive DNS datasets.
    Deduplicate name_value entries (may contain wildcards).
    Save raw response to artifacts.
    """
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    
    async with httpx.AsyncClient(timeout=30, follow_redirects=True) as client:
        try:
            r = await client.get(url)
            r.raise_for_status()
            data = r.json()
        except Exception as e:
            log.warning("crtsh_failed", domain=domain, error=str(e))
            return []
    
    # Save raw
    with open(f"{artifacts_dir}/crtsh.json", "w") as f:
        json.dump(data, f)
    
    subdomains = set()
    for entry in data:
        for name in entry.get("name_value", "").splitlines():
            name = name.strip().lstrip("*.")
            if name.endswith(f".{domain}") or name == domain:
                subdomains.add(name.lower())
    
    return list(subdomains)
```

### Wayback Machine source
```python
# recon/sources/wayback.py
# No API key needed. Rate limit: 1 request per domain.
# Finds subdomains from historical URL crawl data.

async def run_wayback(domain: str, artifacts_dir: str) -> list[str]:
    url = (
        f"http://web.archive.org/cdx/search/cdx"
        f"?url=*.{domain}/*"
        f"&output=text"
        f"&fl=original"
        f"&collapse=urlkey"
        f"&limit=100000"
    )
    
    async with httpx.AsyncClient(timeout=60) as client:
        try:
            r = await client.get(url)
            r.raise_for_status()
        except Exception as e:
            log.warning("wayback_failed", domain=domain, error=str(e))
            return []
    
    with open(f"{artifacts_dir}/wayback.txt", "w") as f:
        f.write(r.text)
    
    subdomains = set()
    import re
    pattern = re.compile(rf"https?://([a-z0-9._-]+\.{re.escape(domain)})[/:]?", re.IGNORECASE)
    for match in pattern.findall(r.text):
        subdomains.add(match.lower().rstrip("."))
    
    return list(subdomains)
```

### Chaos source
```python
# recon/sources/chaos.py
# Requires CHAOS_API_KEY. Free from chaos.projectdiscovery.io
# Pre-built subdomain datasets for thousands of bug bounty programs.

async def run_chaos(domain: str, artifacts_dir: str) -> list[str]:
    if not settings.chaos_api_key:
        return []
    
    url = f"https://dns.projectdiscovery.io/dns/{domain}/subdomains"
    
    async with httpx.AsyncClient(timeout=30) as client:
        try:
            r = await client.get(url, headers={"Authorization": settings.chaos_api_key})
            r.raise_for_status()
            data = r.json()
        except Exception as e:
            log.warning("chaos_failed", domain=domain, error=str(e))
            return []
    
    with open(f"{artifacts_dir}/chaos.json", "w") as f:
        json.dump(data, f)
    
    return [f"{s}.{domain}" for s in data.get("subdomains", [])]
```

### GitHub dorking source
```python
# recon/sources/github.py
# Requires GITHUB_TOKEN.
# Finds subdomains leaked in public repos, configs, CI files.
# Rate limit: 30 requests/min authenticated. Implement sleep.

GITHUB_SEARCH_URL = "https://api.github.com/search/code"

DORK_QUERIES = [
    '"{domain}"',
    '"site:{domain}"',
    '"\.{domain}"',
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
    
    all_text = []
    subdomains = set()
    import re
    subdomain_pattern = re.compile(
        rf"[a-z0-9][a-z0-9._-]*\.{re.escape(domain)}", re.IGNORECASE
    )
    
    async with httpx.AsyncClient(timeout=30) as client:
        for query_template in DORK_QUERIES:
            query = query_template.format(domain=domain)
            try:
                r = await client.get(
                    GITHUB_SEARCH_URL,
                    headers=headers,
                    params={"q": query, "per_page": 100},
                )
                if r.status_code == 403:
                    log.warning("github_rate_limited", domain=domain)
                    break
                r.raise_for_status()
                data = r.json()
                
                for item in data.get("items", []):
                    # Extract from file name + path + repo name
                    text = f"{item.get('name', '')} {item.get('path', '')} {item.get('repository', {}).get('full_name', '')}"
                    all_text.append(text)
                    for match in subdomain_pattern.findall(text):
                        subdomains.add(match.lower())
                
                # Respect rate limit
                await asyncio.sleep(2)
                
            except Exception as e:
                log.warning("github_dork_failed", query=query, error=str(e))
                continue
    
    with open(f"{artifacts_dir}/github.txt", "w") as f:
        f.write("\n".join(all_text))
    
    return list(subdomains)
```

---

## TAKEOVER FINGERPRINTS

### Loading fingerprints.json
```python
# recon/fingerprints.py

import json
from pathlib import Path

FINGERPRINTS_PATH = Path("/app/data/fingerprints.json")
_FINGERPRINTS: list[dict] | None = None


def load_fingerprints() -> list[dict]:
    """
    Load and cache fingerprints from can-i-take-over-xyz.
    
    Expected format (each entry):
    {
      "service": "GitHub Pages",
      "cname": ["github.io"],
      "fingerprint": "There isn't a GitHub Pages site here",
      "discussion": "https://...",
      "documentation": "https://...",
      "vulnerable": true,
      "targets": ["CNAME"]
    }
    
    Only return entries where vulnerable == true.
    """
    global _FINGERPRINTS
    if _FINGERPRINTS is not None:
        return _FINGERPRINTS
    
    if not FINGERPRINTS_PATH.exists():
        log.error("fingerprints_not_found", path=str(FINGERPRINTS_PATH))
        return []
    
    with open(FINGERPRINTS_PATH) as f:
        all_fp = json.load(f)
    
    # Only keep entries marked as vulnerable
    _FINGERPRINTS = [fp for fp in all_fp if fp.get("vulnerable", False)]
    log.info("fingerprints_loaded", count=len(_FINGERPRINTS))
    return _FINGERPRINTS


def find_matching_fingerprint(cname: str) -> dict | None:
    """
    Given a CNAME value, find the matching fingerprint entry.
    Returns the fingerprint dict or None.
    """
    if not cname:
        return None
    
    cname_lower = cname.lower()
    for fp in load_fingerprints():
        for pattern in fp.get("cname", []):
            if pattern.lower() in cname_lower:
                return fp
    return None
```

### Takeover phase logic
```python
# recon/phases/takeover.py

async def run_takeover_phase(target_id: int, scan_run_id: int, artifacts_dir: str) -> dict:
    """
    Check all assets with CNAME records for takeover candidates.
    
    Algorithm:
    1. Load all assets for target where cname IS NOT NULL
    2. For each asset: find_matching_fingerprint(asset.cname)
    3. If fingerprint matches: HTTP GET asset URL, check body
    4. If body matches fingerprint pattern: create Finding
    5. NEVER attempt to claim. Read-only HTTP GET only.
    
    Returns: {checked: N, candidates_found: M}
    """
    fingerprints = load_fingerprints()
    
    async with async_session() as session:
        assets_with_cname = await get_assets_with_cname(session, target_id)
    
    results = []
    semaphore = asyncio.Semaphore(20)  # 20 concurrent HTTP checks
    
    async def check_one(asset):
        async with semaphore:
            fp = find_matching_fingerprint(asset.cname)
            if not fp:
                return None
            
            # Verify with HTTP GET
            url = f"http://{asset.value}"
            try:
                async with httpx.AsyncClient(
                    timeout=10,
                    follow_redirects=False,  # don't follow — we want to see the actual response
                    verify=False,
                ) as client:
                    r = await client.get(url)
                    body = r.text[:2000]
                    http_status = r.status_code
            except Exception:
                body = ""
                http_status = None
            
            # Check body fingerprint
            fingerprint_text = fp.get("fingerprint", "")
            body_matched = fingerprint_text and fingerprint_text.lower() in body.lower()
            
            # Confidence:
            # high   = CNAME matches AND body fingerprint matches
            # medium = CNAME matches AND HTTP unreachable (might be dangling)
            # low    = CNAME matches but HTTP 200 (might be intentional)
            
            if body_matched:
                confidence = "high"
            elif http_status is None:
                confidence = "medium"
            elif http_status >= 400:
                confidence = "medium"
            else:
                confidence = "low"
                # Don't create finding for low confidence — too noisy
                return None
            
            return {
                "asset": asset,
                "fingerprint": fp,
                "confidence": confidence,
                "http_status": http_status,
                "body_excerpt": body[:500],
                "body_matched": body_matched,
            }
    
    checks = await asyncio.gather(*[check_one(a) for a in assets_with_cname], return_exceptions=True)
    
    candidates = [c for c in checks if c and not isinstance(c, Exception)]
    
    # Save results to artifacts
    with open(f"{artifacts_dir}/takeover/checked.jsonl", "w") as f:
        for c in candidates:
            f.write(json.dumps({
                "subdomain": c["asset"].value,
                "cname": c["asset"].cname,
                "service": c["fingerprint"]["service"],
                "confidence": c["confidence"],
                "http_status": c["http_status"],
                "body_matched": c["body_matched"],
            }) + "\n")
    
    # Write findings to DB
    async with async_session() as session:
        for c in candidates:
            await upsert_takeover_finding(session, c, scan_run_id, target_id)
    
    return {"checked": len(assets_with_cname), "candidates_found": len(candidates)}
```

---

## CHANGE DETECTION

```python
# How change detection works (called at end of DNS phase for each asset)
# Compare current asset state to previous snapshot from last scan.

async def detect_changes(asset_id: int, current_scan_id: int) -> list[str]:
    """
    Compare current asset state to previous snapshot.
    Returns list of change type strings.
    e.g. ["cname_changed", "http_status_changed", "tech_changed"]
    """
    async with async_session() as session:
        # Get current snapshot (just created in this scan)
        current = await get_snapshot(session, asset_id, current_scan_id)
        
        # Get most recent previous snapshot (from a different scan)
        previous = await get_previous_snapshot(session, asset_id, current_scan_id)
    
    if not previous:
        return []  # First time seeing this asset — no changes to detect
    
    changes = []
    
    if current.cname != previous.cname and (current.cname or previous.cname):
        changes.append("cname_changed")
    
    if current.is_alive != previous.is_alive:
        changes.append("alive_status_changed")
    
    if current.http_status != previous.http_status:
        changes.append("http_status_changed")
    
    if current.http_title != previous.http_title and current.http_title:
        changes.append("title_changed")
    
    if set(current.technologies or []) != set(previous.technologies or []):
        changes.append("tech_changed")
    
    if current.cloud_provider != previous.cloud_provider and previous.cloud_provider:
        changes.append("cloud_provider_changed")
    
    if current.is_takeover_candidate and not previous.is_takeover_candidate:
        changes.append("became_takeover_candidate")
    
    # Content change — most useful for monitoring
    if (current.response_hash and previous.response_hash
            and current.response_hash != previous.response_hash):
        changes.append("content_changed")
    
    return changes


# Change findings are created for significant change types
CHANGE_FINDING_TYPES = {
    "became_takeover_candidate": ("critical", "Subdomain became takeover candidate"),
    "cname_changed":             ("medium",   "CNAME record changed"),
    "alive_status_changed":      ("low",      "Subdomain alive status changed"),
    "cloud_provider_changed":    ("medium",   "Cloud provider changed"),
    "content_changed":           ("low",      "Response content changed"),
}
```

---

## WORKER DOCKERFILE

```dockerfile
# backend/Dockerfile
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ENV GOPATH=/root/go
ENV PATH=$PATH:/usr/local/go/bin:/root/go/bin

# System packages
RUN apt-get update && apt-get install -y \
    python3.12 python3.12-dev python3-pip \
    curl wget git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Go 1.22 (for ProjectDiscovery tools)
RUN wget -q https://go.dev/dl/go1.22.3.linux-amd64.tar.gz \
    && tar -C /usr/local -xzf go1.22.3.linux-amd64.tar.gz \
    && rm go1.22.3.linux-amd64.tar.gz

# ProjectDiscovery tools
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
RUN go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
RUN go install github.com/projectdiscovery/httpx/cmd/httpx@latest
RUN go install github.com/tomnomnom/assetfinder@latest

# Verify tools are accessible
RUN subfinder -version && dnsx -version && httpx -version

# Create app directories
WORKDIR /app
RUN mkdir -p /app/data /app/artifacts

# Download takeover fingerprints at build time
# (also refreshed at container startup if missing)
RUN curl -s -o /app/data/fingerprints.json \
    https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json \
    && echo "Fingerprints: $(cat /app/data/fingerprints.json | python3 -c 'import sys,json; d=json.load(sys.stdin); print(len(d), "entries")')"

# Python dependencies
COPY requirements.txt .
RUN pip3 install -r requirements.txt

# Application code
COPY . .

# Entrypoint writes subfinder config + optional fingerprint refresh
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# API mode: uvicorn
# Worker mode: entrypoint.sh (writes config) then python worker.py
# Controlled by docker-compose command field
```

### API Dockerfile (simpler — no tools needed)
```dockerfile
# backend/Dockerfile.api
FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
```

Use a single Dockerfile with multi-stage or just two Dockerfiles.
The worker needs Ubuntu + Go tools. The API just needs Python.
With Docker Compose, it's simplest to use two separate Dockerfiles.

---

## GCP DEPLOYMENT PATH (WHEN READY)

This is not needed initially. Design the code now so it requires no changes later.

### Principles that make GCP migration trivial
```
1. All secrets from environment variables → swap .env for Secret Manager at deploy time
2. Artifacts on local volume → swap volume mount for GCS FUSE at deploy time
3. ARQ + Redis → swap for Cloud Tasks if needed (unlikely — ARQ works fine on Cloud Run)
4. Postgres → Cloud SQL for Postgres (same API, just different connection string)
5. No hardcoded localhost URLs → all from config.py
```

### Simple Cloud Run deploy (no Terraform)
```bash
# Deploy API
gcloud run deploy reconai-api \
  --image gcr.io/YOUR_PROJECT/reconai-api \
  --region us-central1 \
  --memory 1Gi \
  --service-account reconai-api-sa@YOUR_PROJECT.iam.gserviceaccount.com \
  --set-secrets="ANTHROPIC_API_KEY=reconai/anthropic-api-key:latest" \
  --set-env-vars="DATABASE_URL=postgresql+asyncpg://..." \
  --allow-unauthenticated

# Deploy Worker (Cloud Run Job for long-running scans)
gcloud run jobs create reconai-worker \
  --image gcr.io/YOUR_PROJECT/reconai-worker \
  --region us-central1 \
  --memory 8Gi --cpu 4 \
  --task-timeout 86400 \
  --service-account reconai-worker-sa@YOUR_PROJECT.iam.gserviceaccount.com \
  --set-secrets="ANTHROPIC_API_KEY=reconai/anthropic-api-key:latest,GITHUB_TOKEN=reconai/github-token:latest" \
  --set-env-vars="DATABASE_URL=postgresql+asyncpg://..."
```

No Terraform needed for initial GCP deployment.
`gcloud` CLI commands + a CI/CD pipeline that builds images is sufficient.

### IAM for GCP (when deploying there)
```
reconai-api-sa:
  roles/cloudsql.client
  roles/secretmanager.secretAccessor
  roles/cloudtasks.enqueuer  (only if using Cloud Tasks instead of ARQ)

reconai-worker-sa:
  roles/cloudsql.client
  roles/secretmanager.secretAccessor
  roles/storage.objectAdmin   (for GCS artifacts bucket)
  roles/aiplatform.user       (if using Vertex AI instead of API key)

Workload Identity (replaces API key for Anthropic when using Vertex):
  Add roles/aiplatform.user to worker service account
  Change code: ChatVertexAI() instead of direct httpx to Anthropic
  Remove ANTHROPIC_API_KEY from Secret Manager
```

---

## CONFIG.PY SPEC

```python
# backend/config.py
from pydantic_settings import BaseSettings, SettingsConfigDict
from functools import lru_cache


class Settings(BaseSettings):
    # Database
    database_url: str = "postgresql+asyncpg://recon:recon@localhost:5432/reconai"
    
    # Redis
    redis_url: str = "redis://localhost:6379"
    
    # Storage
    artifacts_path: str = "./artifacts"
    
    # LLM — at least one required for AI phase
    anthropic_api_key: str = ""
    gemini_api_key: str = ""
    debug_ai: bool = False  # if True, saves LLM I/O to artifacts/debug_ai/
    
    # Recon source API keys — all optional (system works with fewer)
    chaos_api_key: str = ""
    github_token: str = ""
    securitytrails_api_key: str = ""
    virustotal_api_key: str = ""
    censys_api_id: str = ""
    censys_api_secret: str = ""
    urlscan_api_key: str = ""
    shodan_key: str = ""
    
    # Runtime
    max_concurrent_scans: int = 3
    worker_job_timeout: int = 86400  # 24 hours
    
    @property
    def has_llm(self) -> bool:
        return bool(self.anthropic_api_key or self.gemini_api_key)
    
    @property
    def active_source_count(self) -> int:
        """How many API-key sources are configured."""
        keys = [
            self.chaos_api_key, self.github_token,
            self.securitytrails_api_key, self.virustotal_api_key,
            self.censys_api_id,
        ]
        return sum(1 for k in keys if k)
    
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()

settings = get_settings()
```

---

## PROGRESS PUBLISHER SPEC

```python
# recon/progress.py
import json
import asyncio
import time
import structlog
from redis.asyncio import Redis

log = structlog.get_logger()
_redis: Redis | None = None


async def get_redis() -> Redis:
    global _redis
    if _redis is None:
        from config import settings
        _redis = Redis.from_url(settings.redis_url)
    return _redis


async def publish_progress(
    scan_run_id: int,
    phase: str,
    event_type: str,
    data: dict | None = None,
) -> None:
    """
    Publish a progress event to Redis.
    API's SSE endpoint subscribes and forwards to browser.
    
    event_type: progress | phase_start | phase_complete | finding | error | done
    """
    event = {
        "type": event_type,
        "phase": phase,
        "scan_run_id": scan_run_id,
        "timestamp": int(time.time()),
        **(data or {}),
    }
    try:
        r = await get_redis()
        channel = f"scan:{scan_run_id}"
        await r.publish(channel, json.dumps(event))
    except Exception as e:
        # Never let progress publishing crash the scan
        log.warning("progress_publish_failed", error=str(e), event_type=event_type)


# Convenience helpers used throughout orchestrator
async def progress(scan_run_id: int, phase: str, processed: int, total: int, msg: str = ""):
    await publish_progress(scan_run_id, phase, "progress", {
        "processed": processed,
        "total": total,
        "message": msg or f"{phase}: {processed}/{total}",
        "pct": round(processed / total * 100) if total > 0 else 0,
    })

async def phase_started(scan_run_id: int, phase: str):
    await publish_progress(scan_run_id, phase, "phase_start")

async def phase_done(scan_run_id: int, phase: str, summary: dict):
    await publish_progress(scan_run_id, phase, "phase_complete", summary)

async def finding_created(scan_run_id: int, finding_id: int, title: str, severity: str):
    await publish_progress(scan_run_id, "findings", "finding", {
        "finding_id": finding_id,
        "title": title,
        "severity": severity,
    })

async def scan_done(scan_run_id: int, summary: str):
    await publish_progress(scan_run_id, "complete", "done", {"summary": summary})

async def scan_error(scan_run_id: int, phase: str, error: str):
    await publish_progress(scan_run_id, phase, "error", {"error": error})
```

---

## SSE ENDPOINT SPEC

```python
# backend/api/sse.py
from fastapi import APIRouter
from fastapi.responses import StreamingResponse
import asyncio, json
from redis.asyncio import Redis

router = APIRouter()

@router.get("/api/v1/scans/{scan_run_id}/stream")
async def scan_progress_stream(scan_run_id: int):
    """
    SSE endpoint. Browser connects here to receive live scan progress.
    Subscribes to Redis channel: scan:{scan_run_id}
    Forwards each message as an SSE event.
    
    SSE format:
      data: {"type": "progress", "phase": "dns", ...}\n\n
    
    Client disconnects automatically when scan is done
    (after "done" event type is received).
    """
    async def event_generator():
        from config import settings
        r = Redis.from_url(settings.redis_url)
        pubsub = r.pubsub()
        await pubsub.subscribe(f"scan:{scan_run_id}")
        
        try:
            # Send initial connection confirmation
            yield f"data: {json.dumps({'type': 'connected', 'scan_run_id': scan_run_id})}\n\n"
            
            async for message in pubsub.listen():
                if message["type"] != "message":
                    continue
                
                raw = message["data"]
                if isinstance(raw, bytes):
                    raw = raw.decode()
                
                yield f"data: {raw}\n\n"
                
                # Parse to check if this is the final event
                try:
                    parsed = json.loads(raw)
                    if parsed.get("type") == "done":
                        break
                except Exception:
                    pass
        finally:
            await pubsub.unsubscribe(f"scan:{scan_run_id}")
            await r.aclose()
    
    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",  # disable nginx buffering
        },
    )
```

---

## NORMALIZER SPEC

```python
# recon/normalizer.py
import re
import ipaddress


def normalize_subdomain(value: str, root_domains: list[str]) -> str | None:
    """
    Clean, validate, and check scope of a subdomain string.
    Returns normalized subdomain or None if invalid/out of scope.
    """
    if not value:
        return None
    
    s = value.strip().lower()
    s = s.lstrip("*.")     # strip wildcard prefix common in CT logs
    s = s.rstrip(".")      # strip trailing dot (DNS artifact)
    
    # Must look like a valid hostname
    if not re.match(r'^[a-z0-9]([a-z0-9\-\.]*[a-z0-9])?$', s):
        return None
    
    # Reject bare IPs
    try:
        ipaddress.ip_address(s)
        return None
    except ValueError:
        pass
    
    # Must contain at least one dot
    if "." not in s:
        return None
    
    # Must be within at least one root domain
    in_scope = any(
        s == rd or s.endswith("." + rd)
        for rd in root_domains
    )
    if not in_scope:
        return None
    
    return s


def deduplicate_subdomains(subdomains: list[str], root_domains: list[str]) -> list[str]:
    """
    Normalize and deduplicate a list of subdomains.
    Returns sorted unique list.
    """
    seen = set()
    result = []
    for s in subdomains:
        normalized = normalize_subdomain(s, root_domains)
        if normalized and normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
    return sorted(result)
```

---

## .ENV.EXAMPLE

```bash
# .env.example — copy to .env and fill in values

# Database (don't change if using docker-compose)
DATABASE_URL=postgresql+asyncpg://recon:recon@db:5432/reconai

# Redis (don't change if using docker-compose)
REDIS_URL=redis://redis:6379

# Storage
ARTIFACTS_PATH=/app/artifacts

# ── LLM (at least one required for AI phase) ──────────
ANTHROPIC_API_KEY=sk-ant-...
# GEMINI_API_KEY=AIza...     # alternative or complement

# ── Recon sources ─────────────────────────────────────
# More keys = more subdomain coverage
# All are optional — system works with zero keys (using only crtsh + wayback)

GITHUB_TOKEN=ghp_...          # github.com/settings/tokens (read:org scope)
CHAOS_API_KEY=...              # chaos.projectdiscovery.io (free)
VIRUSTOTAL_API_KEY=...         # virustotal.com/gui/my-apikey (free tier)
CENSYS_API_ID=...              # app.censys.io/account/api
CENSYS_API_SECRET=...
SECURITYTRAILS_API_KEY=...     # securitytrails.com (free: 50/month)
URLSCAN_API_KEY=...            # urlscan.io (free tier)
SHODAN_KEY=...                 # shodan.io (optional, paid for full API)

# ── Debug ─────────────────────────────────────────────
DEBUG_AI=false                 # set true to save LLM I/O to artifacts/debug_ai/
```

---

## COMPLETE API KEY REFERENCE

```
REQUIRED FOR AI PHASE (get at least one):
  ANTHROPIC_API_KEY     console.anthropic.com                    ~$5–20/month for regular use
  GEMINI_API_KEY        aistudio.google.com/apikey               free tier: 1500 req/day

TIER 1 — HIGH IMPACT, FREE:
  GITHUB_TOKEN          github.com/settings/tokens               free, massive subdomain coverage
  CHAOS_API_KEY         chaos.projectdiscovery.io/register       free public dataset

TIER 2 — SIGNIFICANT COVERAGE IMPROVEMENT:
  VIRUSTOTAL_API_KEY    virustotal.com/gui/my-apikey             free: 500 req/day
  CENSYS_API_ID         app.censys.io/account/api                free: 250 queries/month
  CENSYS_API_SECRET     (same page)
  URLSCAN_API_KEY       urlscan.io/user/signup                   free: 5000/month

TIER 3 — OPTIONAL, ADD LATER:
  SECURITYTRAILS_API_KEY securitytrails.com/app/account          free: 50/month; paid ~$50/month
  SHODAN_KEY            account.shodan.io                        free: limited; $69/year for API
  BINARYEDGE_API_KEY    app.binaryedge.io/account/api            free: 250/month
  WHOISXML_API_KEY      user.whoisxmlapi.com                     free: 500 credits/month

NOTE: SecurityTrails, Censys, VirusTotal, Shodan, and Urlscan are also integrated
      via subfinder's provider-config.yaml automatically. You do NOT need to write
      separate code for these — just set the env vars and subfinder uses them.
```
