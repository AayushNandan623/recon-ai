# RECONAI — FINAL ARCHITECTURE (AFTER CRITICAL REVIEW)
# Version 3.0 — Simplified, practical, local-first
# For 1–2 person recon team. Optimized for daily use, not architectural impressiveness.

---

## CRITICAL REVIEW: WHAT THE PREVIOUS ARCHITECTURE GOT WRONG

This section explains every major change and why. Read before building.

### ❌ REJECTED: LangGraph
**Why it was in v2:** Checkpointing + parallel fan-out for long-running jobs.
**Why it is rejected:**
LangGraph is designed for LLM reasoning chains where the next step depends
on an LLM decision. Recon pipelines are deterministic: subdomain → DNS →
HTTP → takeover. The execution order never changes. LLM has no say in which
phase runs next. Using LangGraph here is like using React to render a static
HTML file — the abstraction does not match the problem.

The real needs (checkpoint/resume + parallel execution) are solved with:
- A `scan_phases` Postgres table (5 rows per scan, tracks completion)
- `asyncio.gather()` for parallel source fetches within a phase
- ARQ job timeout set to 24h

Operational cost of LangGraph: learning curve, opaque execution, hard to
debug 6-hour jobs, framework upgrades break behavior, poor logging.
Operational cost of the replacement: zero — it's plain Python.

**Decision: REJECTED. Use plain asyncio + Postgres phase tracking.**

---

### ❌ REJECTED: Cloud Run Jobs + Cloud Tasks + Pub/Sub + Firestore + Terraform
**Why it was in v2:** GCP-native, IAM auth, scales to enterprise.
**Why it is rejected:**
This is a personal recon tool for 1–2 people. The previous architecture
introduced 8 GCP services to solve a problem that is fully handled by:
- ARQ (async job queue backed by Redis — handles 24h jobs natively)
- Postgres (replaces Firestore — SQL is more queryable, better for assets)
- SSE/Redis pub-sub (replaces Pub/Sub for progress streaming)
- Docker Compose (replaces Terraform + Cloud Run)

Terraform for a personal tool is premature. IAM complexity for a system
with one user is overhead with no benefit. Firestore is a NoSQL store that
makes the rich querying needed for asset filtering (by cloud provider, by
flag, by source, etc.) painful and expensive.

GCP deployment can happen later via Cloud Run with a single Dockerfile and
a .env file. It does not require Terraform or 8 GCP services.

**Decision: REJECTED for now. Docker Compose locally. Simple Cloud Run
deploy later if needed. No Terraform. No Firestore. No Pub/Sub.**

---

### ✅ KEPT: GCP IAM auth for production (but postponed)
When the system is deployed to Cloud Run in the future, use Workload
Identity + ADC. This costs nothing to implement at that point — just
remove the explicit API key from the environment and ADC takes over.
Designing for it now means no code changes when you do deploy to GCP.

**Decision: Design code so credentials are loaded from environment/files,
never hardcoded. This makes future GCP IAM migration trivial.**

---

### ❌ REJECTED: "Agent" terminology and framing
The previous architecture called every recon function an "agent". This
framing implies autonomous decision-making that does not exist here.
A function that runs subfinder and returns subdomains is not an agent —
it is a source executor. Calling it an agent adds no value and
misleads future developers about the system's behavior.

**Decision: Use executor, source, phase, worker, orchestrator.**

---

### ✅ ADOPTED: ARQ instead of RQ
RQ (Redis Queue) spawns synchronous worker processes. The entire backend
uses async Python (FastAPI, asyncio, asyncpg). Running sync workers
alongside async code creates two execution models that don't compose.
ARQ is async-native, works with the same event loop, and is simpler to
integrate with asyncio-based tools like httpx and asyncio.create_subprocess_exec.

ARQ supports long-running jobs with configurable `job_timeout`.
A 24-hour recon job is just `job_timeout=86400` in the ARQ settings.

**Decision: ADOPTED. ARQ replaces RQ.**

---

### ✅ ADOPTED: PostgreSQL + SQLAlchemy (async) instead of Firestore
Firestore is a poor fit for this use case. Assets need rich filtering:
"give me all alive subdomains with a CNAME to Heroku that we haven't
checked in 2 days". This is a SQL query. In Firestore it's multiple
round trips and composite index management.

Postgres with asyncpg is:
- Faster for this workload
- More queryable (SQL WHERE clauses, JOINs, aggregates)
- Easier to inspect directly (psql)
- Better for change tracking (window functions for diffs)
- Runs locally in Docker — no cloud dependency

**Decision: ADOPTED. Postgres via SQLAlchemy async.**

---

### ✅ ADOPTED: SSE (Server-Sent Events) instead of WebSocket for progress
WebSocket is bidirectional. Scan progress is unidirectional (server → client).
SSE is simpler, works over standard HTTP, requires no special server setup,
reconnects automatically in the browser, and is sufficient for a one-way
progress stream.

Progress events flow: ARQ worker → Redis pub/sub → SSE endpoint → browser.

**Decision: ADOPTED. SSE for scan progress streaming.**

---

### ✅ ADOPTED: Heuristic interestingness scoring before AI
The previous architecture sent all findings to the LLM. This is expensive
and slow. Most recon findings are low-signal (info status codes, common
tech stacks, expected subdomains). A simple heuristic pre-scorer can
eliminate 80% of findings from AI processing:

Scoring rules (deterministic, no LLM):
- Takeover candidate: +50 points
- Admin/panel in subdomain or title: +30 points
- Staging/dev/test in subdomain: +20 points
- New this scan (never seen before): +15 points
- Cloud provider mismatch (CNAME vs A record): +10 points
- HTTP 200 on non-www: +5 points
- Dead (NXDOMAIN, no HTTP): -20 points

Only findings above threshold (e.g. score ≥ 40) get sent to LLM for
explanation and narrative. This cuts LLM costs by ~80%.

**Decision: ADOPTED. Heuristic scorer runs before AI phase.**

---

### ✅ ADOPTED: Raw artifact storage (local filesystem)
Every tool run stores its raw stdout to disk:
`./artifacts/{target_id}/{scan_run_id}/subdomain/subfinder.txt`
`./artifacts/{target_id}/{scan_run_id}/dns/dnsx.jsonl`

This is critical for:
- Debugging wrong normalizations without re-running the tool
- Re-parsing with a fixed normalizer
- Audit trail of what the tool actually returned
- Replaying a phase without network calls

Storage cost: ~50MB per large scan. Trivial.

**Decision: ADOPTED. Store to local filesystem. Use volume mount in Docker.**

---

### ✅ ADOPTED: Source attribution
Track which sources discovered each subdomain (subfinder, crtsh, github, etc.).
Stored as a simple array in the asset table.

Why it matters:
- If subfinder finds something crt.sh doesn't, the source tells you why
- High source count (found by 5+ sources) = higher confidence
- Source attribution helps tune which sources are actually useful

**Decision: ADOPTED. sources string[] column on assets table.**

---

### ✅ ADOPTED: Automatic tagging
Simple rule-based tags applied during normalization phase:
- Subdomain contains "admin", "portal", "dashboard" → tag: admin
- Subdomain contains "staging", "stage", "stg" → tag: staging
- Subdomain contains "dev", "development", "sandbox" → tag: dev
- Subdomain contains "api", "rest", "graphql" → tag: api
- Subdomain contains "auth", "login", "sso", "oauth" → tag: auth
- Subdomain contains "backup", "old", "legacy" → tag: legacy
- is_takeover_candidate = true → tag: takeover
- technologies contains "WordPress" → tag: cms

Tags are stored as string array. Used in UI filters.
No LLM needed. Simple pattern matching. Fast.

**Decision: ADOPTED. Pattern-based tagger in normalizer.**

---

### ✅ ADOPTED: Asset relationship graph (data graph, NOT LLM graph)
Track explicit relationships between assets in a separate `asset_relations`
table, not a graph database. Postgres is sufficient for this scale.

Relationships worth tracking:
- CNAME chain: api.company.com → CNAME → prod-api.herokudns.com
- Redirect chain: www.company.com → 301 → company.com
- Infrastructure cluster: assets sharing same /24 IP block
- Same NS records: assets with identical nameservers (same infra)

This enables queries like "show me all assets that share infrastructure
with this takeover candidate" without a graph DB.

**Decision: ADOPTED. Simple `asset_relations` table in Postgres.**

---

### ❌ REJECTED: Screenshots (gowitness/Playwright) for now
Screenshots add 3 things: storage costs, Chromium dependency in Docker,
and a slow extra phase. The current value of screenshots is marginal
compared to title + status code + tech stack from httpx.

Postpone until the core pipeline is stable and the primary value
(subdomain + DNS + HTTP + takeover) is proven.

**Decision: POSTPONED to v2. Not in initial build.**

---

### ❌ REJECTED: Port scanning, dark web, leaked credentials, vuln scanning
These are out of scope for a focused recon intelligence tool:
- Port scanning (naabu): adds significant scan time, most bug bounty
  programs don't pay for port-based findings, rate limit issues
- Dark web: completely different toolchain, legal complexity, low signal
- Leaked creds: requires third-party data (HaveIBeenPwned, etc.), scope creep
- Vuln scanning (nuclei): active scanning, different consent model than passive recon

The system's core value is passive/semi-passive recon and attack surface
mapping. Adding active scanning changes the risk profile entirely.

**Decision: REJECTED permanently for this tool's scope.**

---

## FINAL ARCHITECTURE

```
Browser (React SPA)
       │
       │  HTTP REST + SSE (progress stream)
       ▼
FastAPI (single process, async)
       │
       ├── REST API routes
       ├── SSE /api/scans/{id}/stream  ← scan progress
       ├── Redis pub/sub consumer → SSE
       │
       ├── Postgres (SQLAlchemy async)
       │     all persistent state
       │
       └── ARQ (async job queue via Redis)
             └── ReconOrchestrator
                   ├── Phase 1: SubdomainPhase (asyncio.gather all sources)
                   ├── Phase 2: DnsPhase (dnsx batch)
                   ├── Phase 3: HttpPhase (httpx batch)
                   ├── Phase 4: TakeoverPhase (CNAME fingerprints)
                   ├── Phase 5: TaggingPhase (pattern rules)
                   ├── Phase 6: ScoringPhase (heuristics)
                   └── Phase 7: AiPhase (LLM for top-N findings only)
```

Everything runs in a single Docker Compose stack:
- `api` container: FastAPI
- `worker` container: ARQ worker (same codebase, different entrypoint)
- `db` container: Postgres 16
- `redis` container: Redis 7
- `frontend` container: Vite/React (nginx in prod)

One docker-compose up. No cloud dependencies.

---

## FINAL DIRECTORY STRUCTURE

```
reconai/
│
├── backend/
│   ├── main.py                    # FastAPI app factory
│   ├── config.py                  # settings from env vars (pydantic-settings)
│   ├── worker.py                  # ARQ worker entrypoint + function registry
│   │
│   ├── db/
│   │   ├── models.py              # ALL SQLAlchemy models in one file
│   │   ├── session.py             # async engine + session factory
│   │   └── migrations/            # Alembic migrations
│   │       └── versions/
│   │
│   ├── api/                       # FastAPI routers
│   │   ├── targets.py
│   │   ├── scans.py
│   │   ├── assets.py
│   │   ├── findings.py
│   │   ├── changes.py
│   │   ├── report.py
│   │   └── sse.py                 # SSE progress stream endpoint
│   │
│   ├── recon/
│   │   ├── orchestrator.py        # top-level: runs phases in order, checkpoints
│   │   ├── checkpoint.py          # read/write phase status to Postgres
│   │   ├── progress.py            # publish events to Redis pub/sub
│   │   │
│   │   ├── phases/
│   │   │   ├── subdomain.py       # aggregates all sources in parallel
│   │   │   ├── dns.py             # dnsx batch enrichment
│   │   │   ├── http.py            # httpx batch probing
│   │   │   ├── takeover.py        # CNAME fingerprint detection
│   │   │   ├── tagging.py         # rule-based asset tagging
│   │   │   └── scoring.py         # heuristic interestingness scoring
│   │   │
│   │   ├── sources/               # one file per subdomain data source
│   │   │   ├── base.py
│   │   │   ├── subfinder.py       # wraps subfinder binary
│   │   │   ├── crtsh.py           # crt.sh HTTP API
│   │   │   ├── wayback.py         # Wayback CDX API
│   │   │   ├── chaos.py           # ProjectDiscovery Chaos
│   │   │   └── github.py          # GitHub code search dorking
│   │   │
│   │   ├── normalizer.py          # dedup, clean, validate subdomains
│   │   ├── fingerprints.py        # takeover fingerprint list (from can-i-take-over-xyz)
│   │   └── cloud_detect.py        # infer cloud provider from A/CNAME
│   │
│   ├── intelligence/
│   │   └── ai.py                  # ALL LLM calls — structured prompts, no framework
│   │
│   └── storage/
│       └── artifacts.py           # raw output file management
│
├── frontend/
│   ├── src/
│   │   ├── App.tsx
│   │   ├── pages/
│   │   │   ├── Dashboard.tsx
│   │   │   └── TargetDetail.tsx
│   │   ├── components/
│   │   │   ├── AssetTable.tsx
│   │   │   ├── FindingCard.tsx
│   │   │   ├── ScanProgress.tsx   # SSE consumer
│   │   │   ├── ChangesFeed.tsx
│   │   │   └── TagFilter.tsx
│   │   ├── hooks/
│   │   │   ├── useSSE.ts
│   │   │   └── useTarget.ts
│   │   ├── api.ts
│   │   └── types.ts
│   ├── Dockerfile
│   └── package.json
│
├── docker-compose.yml
├── docker-compose.prod.yml        # override for production
├── .env.example
└── README.md
```

---

## FINAL DATABASE MODEL

All models in `backend/db/models.py`. PostgreSQL via SQLAlchemy async.

### Design principles
- JSONB for variable-length lists (records, technologies, tags, sources)
  — avoids separate junction tables for things we always query together
- Integer IDs — simpler than UUIDs for a personal tool, faster joins
- Denormalized counters on targets — avoid COUNT(*) on every dashboard load
- asset_snapshots is append-only — never update, only insert

```python
# The field names and types below are the specification.
# The agent implements these as SQLAlchemy models.

class Target:
    id:                  Integer, primary key
    created_at:          DateTime
    updated_at:          DateTime
    name:                String(255)        "Stripe"
    root_domains:        ARRAY(String)      ["stripe.com", "stripe.network"]
    program_url:         String(500)        HackerOne/Bugcrowd URL
    notes:               Text
    status:              String(20)         active | paused | archived
    scan_interval_hours: Integer            24
    last_scanned_at:     DateTime nullable
    # Denormalized counters — updated after each scan
    asset_count:         Integer default 0
    alive_count:         Integer default 0
    finding_count:       Integer default 0
    open_finding_count:  Integer default 0


class ScanRun:
    id:                  Integer, primary key
    target_id:           Integer FK → targets
    created_at:          DateTime
    completed_at:        DateTime nullable
    triggered_by:        String(20)         manual | scheduled
    status:              String(20)         queued | running | complete | failed | partial
    current_phase:       String(50)
    error_message:       Text
    # Populated on complete
    subdomains_found:    Integer
    assets_new:          Integer
    assets_changed:      Integer
    assets_gone:         Integer
    findings_created:    Integer
    ai_summary:          Text              AI-generated scan summary


class ScanPhase:
    # Checkpoint table — one row per phase per scan
    # This is how the orchestrator knows where to resume
    id:                  Integer, primary key
    scan_run_id:         Integer FK → scan_runs
    phase_name:          String(50)         subdomain | dns | http | takeover | tagging | scoring | ai
    status:              String(20)         pending | running | complete | failed | skipped
    started_at:          DateTime nullable
    completed_at:        DateTime nullable
    items_processed:     Integer default 0
    items_total:         Integer default 0
    error_message:       Text
    result_summary:      JSONB              phase-specific stats


class Asset:
    id:                  Integer, primary key
    target_id:           Integer FK → targets
    first_seen:          DateTime
    last_seen:           DateTime
    last_scan_id:        Integer FK → scan_runs

    asset_type:          String(20)         subdomain | ip
    value:               String(500)        "api.stripe.com"
    
    # Status
    is_alive:            Boolean default True
    is_new:              Boolean default False   reset to False after first scan seeing it

    # DNS — JSONB for flexibility, no separate tables
    a_records:           ARRAY(String)
    aaaa_records:        ARRAY(String)
    cname:               String(500)        final CNAME target
    cname_chain:         ARRAY(String)      full resolution chain
    mx_records:          ARRAY(String)
    ns_records:          ARRAY(String)
    txt_records:         ARRAY(String)
    dns_resolves:        Boolean
    asn:                 String(50)
    asn_org:             String(255)
    cloud_provider:      String(50)         aws | gcp | azure | cloudflare | fastly | akamai | ""
    cdn:                 String(50)

    # HTTP
    http_status:         Integer nullable
    https_status:        Integer nullable
    http_title:          String(500)
    https_title:         String(500)
    http_server:         String(255)
    technologies:        ARRAY(String)
    redirect_chain:      ARRAY(String)
    content_length:      Integer nullable
    response_hash:       String(64)         SHA256 of response — detect content changes

    # Flags
    has_login_panel:     Boolean default False
    has_admin_panel:     Boolean default False

    # Takeover
    is_takeover_candidate:   Boolean default False
    takeover_service:        String(100)
    takeover_confidence:     String(20)     low | medium | high
    takeover_evidence:       Text
    takeover_status:         String(20)     unverified | confirmed | false_positive | reported
    
    # Tagging + scoring
    tags:                ARRAY(String)      ["admin", "staging", "takeover", "api"]
    interest_score:      Integer default 0  heuristic 0–100
    ai_priority_score:   Integer nullable   LLM 0–100, only set for top-N

    # Source tracking
    sources:             ARRAY(String)      ["subfinder", "crtsh", "github"]
    source_count:        Integer default 0  len(sources) — useful for filtering

    UNIQUE constraint: (target_id, asset_type, value)


class AssetSnapshot:
    # Append-only. One row per asset per scan. Used for change detection.
    # Keep only fields that meaningfully change.
    id:                  Integer, primary key
    asset_id:            Integer FK → assets
    scan_run_id:         Integer FK → scan_runs
    created_at:          DateTime
    
    is_alive:            Boolean
    a_records:           ARRAY(String)
    cname:               String(500)
    http_status:         Integer nullable
    https_status:        Integer nullable
    http_title:          String(500)
    technologies:        ARRAY(String)
    is_takeover_candidate: Boolean
    cloud_provider:      String(50)
    response_hash:       String(64)


class AssetRelation:
    # Simple edge table for asset relationships
    id:                  Integer, primary key
    source_asset_id:     Integer FK → assets
    target_asset_id:     Integer FK → assets
    relation_type:       String(50)
        # cname_points_to    api.co → prod.herokudns.com
        # redirect_to        www.co → co
        # shares_ip_block    two assets in same /24
        # shares_nameserver  two assets with same NS
    created_at:          DateTime


class Finding:
    id:                  Integer, primary key
    target_id:           Integer FK → targets
    asset_id:            Integer FK → assets
    scan_run_id:         Integer FK → scan_runs
    created_at:          DateTime
    updated_at:          DateTime
    
    finding_type:        String(50)
        # takeover_candidate
        # exposed_panel
        # new_interesting_asset
        # tech_exposure        (old CMS version, etc.)
        # dns_misconfiguration
        # cloud_storage_public
        # subdomain_gone       (was in scope, now dead)
        # content_changed      (response_hash diff)
    
    title:               String(500)
    description:         Text
    severity:            String(20)     info | low | medium | high | critical
    confidence:          String(20)     low | medium | high
    asset_value:         String(500)    denormalized for display without join
    evidence:            JSONB          raw structured evidence
    reproduction_steps:  ARRAY(Text)    how to VERIFY (never exploit)
    
    # AI enrichment (only for top-scored findings)
    ai_explanation:      Text
    ai_priority_score:   Integer nullable
    ai_bounty_likelihood: String(20)
    ai_suggested_action: Text
    
    status:              String(20)     open | investigating | false_positive | resolved | reported
    notes:               Text
    is_new:              Boolean        True until first view
    
    UNIQUE constraint: (target_id, asset_id, finding_type)
    # Prevents duplicate findings of same type for same asset across scans
    # ON CONFLICT DO UPDATE evidence, updated_at
```

### Indexes to create
```sql
-- Most common query patterns:
CREATE INDEX ON assets(target_id, is_alive);
CREATE INDEX ON assets(target_id, is_takeover_candidate) WHERE is_takeover_candidate = true;
CREATE INDEX ON assets(target_id, is_new) WHERE is_new = true;
CREATE INDEX ON assets USING GIN(tags);              -- tag filtering
CREATE INDEX ON assets USING GIN(sources);            -- source filtering
CREATE INDEX ON assets(interest_score DESC);          -- sorting by score
CREATE INDEX ON findings(target_id, status);
CREATE INDEX ON findings(target_id, finding_type);
CREATE INDEX ON asset_snapshots(asset_id, scan_run_id);
CREATE INDEX ON scan_phases(scan_run_id, phase_name);
```

---

## ORCHESTRATION MODEL

No LangGraph. No Cloud Tasks. No message bus. Plain Python.

### How a scan runs
```
1. API receives POST /api/v1/targets/{id}/scan
2. Creates ScanRun row in Postgres (status=queued)
3. Creates 7 ScanPhase rows (all status=pending)
4. Enqueues ARQ job: run_scan(scan_run_id)
5. Returns {scan_run_id, status: "queued"} to client

6. ARQ worker picks up run_scan job
7. Loads ScanRun + Target from Postgres
8. Calls ReconOrchestrator.run(scan_run)

9. Orchestrator iterates through phases:
   for phase_name in ["subdomain", "dns", "http", "takeover", "tagging", "scoring", "ai"]:
       phase_row = get_scan_phase(scan_run_id, phase_name)
       if phase_row.status == "complete":
           continue  # ← CHECKPOINT RESUME: skip completed phases
       
       mark_phase_running(phase_row)
       publish_progress(scan_run_id, phase_name, "started")
       
       result = await run_phase(phase_name, scan_run, target)
       
       mark_phase_complete(phase_row, result)
       publish_progress(scan_run_id, phase_name, "complete", result)

10. Mark ScanRun complete
11. Update target denormalized counters
12. Diff snapshots → create Change findings
```

### Why this is better than LangGraph for this use case
- You can read this in 30 seconds and understand exactly what happens
- When a phase fails, the error is in the ScanPhase row — one SQL query
- Resume works by checking phase status — no framework state to corrupt
- No dependency on external package version compatibility
- Debugging a 6-hour job means reading Postgres rows, not LangGraph traces

### Progress publishing (Redis → SSE)
```
Worker publishes to Redis channel: f"scan:{scan_run_id}"

Event shape:
{
  "type":       "progress" | "phase_complete" | "finding" | "error" | "done",
  "phase":      "dns",
  "processed":  3421,
  "total":      8473,
  "message":    "DNS enriching 3421/8473",
  "timestamp":  1234567890
}

SSE endpoint subscribes to Redis channel and streams to browser.
Client reconnects automatically (SSE built-in reconnect).
```

### ARQ worker configuration
```python
# worker.py
from arq import cron
from arq.connections import RedisSettings

class WorkerSettings:
    functions = [run_scan]
    redis_settings = RedisSettings.from_dsn(REDIS_URL)
    job_timeout = 86400          # 24 hours max per job
    max_jobs = 5                 # 5 concurrent scans max
    health_check_interval = 30
    retry_jobs = True
    max_tries = 3
```

---

## RECON PIPELINE — PHASE SPECIFICATIONS

### Phase 1: Subdomain Discovery
```
Runs all sources in parallel via asyncio.gather.
Each source is an async function returning list[str].
Saves raw output to: artifacts/{target_id}/{scan_id}/subdomain/{source}.txt

Sources (in order of typical yield):
  subfinder    — run binary with provider-config.yaml (wraps 30+ APIs)
  crtsh        — HTTP request to crt.sh JSON API
  wayback      — HTTP request to CDX API
  chaos        — HTTP request to Chaos API (if key present)
  github       — GitHub search API (if token present)

Sources that do NOT require extra keys (run always):
  subfinder (without provider config — uses built-in passive sources)
  crtsh
  wayback

Sources that use provider config (run if keys present):
  subfinder with config (adds SecurityTrails, Censys, VirusTotal, etc.)
  chaos
  github

After all sources complete:
  Deduplicate (lowercase, strip wildcards)
  Filter out non-subdomains of root_domains
  Upsert into assets table (INSERT ... ON CONFLICT DO UPDATE last_seen, sources)
  
Estimated time: 5–60 minutes depending on target size and source availability
```

### Phase 2: DNS Enrichment
```
Input: all assets from this target where dns_resolves is null (not yet enriched)
       OR last_seen < now() - interval '24 hours' (re-enrich stale)

Process:
  Batch assets into groups of 500
  For each batch: pipe subdomains to dnsx stdin
  Parse JSONL output
  Update asset rows
  Create AssetSnapshot for each asset
  Save raw dnsx output to artifacts

dnsx flags to use:
  -a -aaaa -cname -mx -ns -txt  (all record types)
  -resp                          (include responses)
  -json                          (JSONL output)
  -retry 2
  -rate-limit 500                (500 DNS queries/sec — adjust for VPS)

After: run cloud_detect on each asset (infer provider from CNAME + A records)

Estimated time: 10–30 minutes for 10k subdomains
```

### Phase 3: HTTP Probing
```
Input: assets where dns_resolves = true

Process:
  Pipe alive subdomains to httpx stdin
  Parse JSONL output
  Update asset rows (status, title, tech, server, redirect chain)
  Compute response_hash = SHA256 of response body first 8KB
  Set has_login_panel / has_admin_panel from title + URL patterns
  Save raw httpx output to artifacts

httpx flags:
  -json -silent
  -title -status-code -tech-detect
  -web-server -content-length
  -follow-redirects -max-redirects 5
  -timeout 10
  -rate-limit 100
  -threads 100

Estimated time: 20–60 minutes for 10k alive subdomains
```

### Phase 4: Takeover Detection
```
Input: assets where cname IS NOT NULL and cname != ''

Process:
  Load fingerprints from fingerprints.json (can-i-take-over-xyz format)
  For each asset with a CNAME:
    Check if CNAME matches any fingerprint's cname_pattern
    If match found: HTTP GET the subdomain
    Check if response body contains fingerprint's body_pattern
    If body match: create/update Finding (type=takeover_candidate)
    Update asset: is_takeover_candidate, takeover_service, takeover_confidence

IMPORTANT: system NEVER claims, registers, or interacts beyond HTTP GET
           to verify the fingerprint. Read-only verification only.

Run in parallel: asyncio.gather with semaphore(20) to limit concurrent HTTP

Fingerprint source: download fingerprints.json at Docker build time from:
  https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json
  Cache in image. Update periodically by rebuilding image.

Estimated time: 5–15 minutes
```

### Phase 5: Tagging
```
Input: all assets for this target

Process (pure pattern matching — no LLM):
  Apply tag rules to asset.value (subdomain) and asset.http_title

Tag rules:
  "admin", "administrator", "panel", "dashboard" → "admin"
  "staging", "stage", "stg", "uat", "qa"         → "staging"
  "dev", "development", "sandbox", "local"        → "dev"
  "api", "rest", "graphql", "gql", "rpc"          → "api"
  "auth", "login", "signin", "sso", "oauth", "idp" → "auth"
  "backup", "bkp", "old", "legacy", "archive"     → "legacy"
  "test", "testing", "demo", "poc", "proof"       → "test"
  "internal", "intranet", "corp", "vpn"           → "internal"
  is_takeover_candidate = true                    → "takeover"
  cloud_provider = "aws" and cname contains "s3"  → "storage"
  technologies contains WordPress/Drupal/Joomla   → "cms"

Estimated time: < 1 minute
```

### Phase 6: Heuristic Scoring
```
Input: all assets for this target

Scoring (additive, deterministic):
  +50  is_takeover_candidate = true
  +30  tags contains "admin" or "auth"
  +20  tags contains "staging" or "dev" or "legacy"
  +15  is_new = true (first scan seeing this asset)
  +15  source_count >= 3 (found by many sources = more real)
  +10  has_login_panel or has_admin_panel
  +10  cloud_provider = "aws" or "azure" (cloud infra is interesting)
  +10  technologies contains known vulnerable software (old WordPress, etc.)
  + 5  http_status = 200 and is_alive = true
  + 5  cname is not null (CNAMEs are always worth investigating)
  - 5  http_status in (301, 302) and no interesting title
  -20  not is_alive (NXDOMAIN, no HTTP response)
  -10  http_status = 404 with no CNAME (dead and boring)

Score range: 0–100 (clamped)
Write score to asset.interest_score

This runs before AI phase.
Only assets with interest_score >= 40 are sent to LLM for explanation.
Takeover candidates always sent to LLM regardless of score.

Estimated time: < 1 minute
```

### Phase 7: AI Enrichment
```
Input: findings created in this scan_run_id + top-scored assets

Process:
  1. Prioritize findings:
     - Select all findings with status=open from this scan
     - Add heuristic context
     - Send to LLM in batches of 30
     - Write priority scores + explanations back to findings

  2. Explain top assets:
     - Select assets where interest_score >= 60 AND ai_priority_score IS NULL
     - Cap at 50 assets per scan (cost control)
     - For each: send context to LLM
     - Write ai_explanation, ai_priority_score to asset

  3. Generate scan summary:
     - Gather stats + top 10 findings + notable new assets
     - Send to LLM
     - Write to scan_run.ai_summary

All LLM calls: direct httpx to Anthropic/Vertex API
No LangChain. No LangGraph. No framework.

Cost guardrail: if findings + top_assets > 100, log warning and process only top 100.

Estimated time: 5–15 minutes (rate limited by LLM API)
```

---

## API CONTRACT

```
# Targets
GET    /api/v1/targets
POST   /api/v1/targets
GET    /api/v1/targets/{id}
PATCH  /api/v1/targets/{id}
DELETE /api/v1/targets/{id}

# Scans
POST   /api/v1/targets/{id}/scan          trigger new scan
GET    /api/v1/targets/{id}/scans         list scan history
GET    /api/v1/scans/{id}                 detail + phase breakdown
DELETE /api/v1/scans/{id}                 attempt cancel

# Live progress
GET    /api/v1/scans/{id}/stream          SSE stream — text/event-stream

# Assets
GET    /api/v1/targets/{id}/assets        filterable:
                                            ?alive=true
                                            ?tags=admin,takeover
                                            ?cloud=aws
                                            ?is_new=true
                                            ?min_score=40
                                            ?source=github
                                            &sort=interest_score
                                            &limit=100&offset=0
GET    /api/v1/assets/{id}                full detail

# Findings
GET    /api/v1/targets/{id}/findings      filterable by type, status, severity
GET    /api/v1/findings/{id}
PATCH  /api/v1/findings/{id}              update status/notes

# Changes (diff between two scans)
GET    /api/v1/targets/{id}/changes       ?since_scan_id=X

# Reports
POST   /api/v1/targets/{id}/report        generate + store
GET    /api/v1/targets/{id}/report        retrieve last generated
```

---

## ARTIFACT STORAGE

All raw tool output stored to local filesystem.
Mounted as a Docker volume. Backed up separately if needed.

```
Structure:
  ./artifacts/
    {target_id}/
      {scan_run_id}/
        subdomain/
          subfinder.txt        (raw stdout, one subdomain per line)
          crtsh.json           (raw JSON response)
          wayback.txt          (raw URLs from CDX)
          chaos.json
          github.json
        dns/
          dnsx.jsonl           (raw dnsx JSONL output)
        http/
          httpx.jsonl          (raw httpx JSONL output)
        takeover/
          checked.jsonl        (asset → result pairs)
        ai/
          findings_batch_1.json  (LLM input/output pairs for debugging)
          summary.json

Why this matters:
  If the DNS normalizer has a bug, re-run dns phase using the stored
  dnsx.jsonl — no DNS queries needed.
  
  If AI gives bad prioritization, inspect findings_batch_1.json to see
  exactly what was sent and returned.

Storage estimate: ~50MB per large scan, ~500MB for 10 targets × 10 scans.
```

---

## FRONTEND SPECIFICATION

### Stack
```
React 18 + TypeScript + Vite
TanStack Query v5 — data fetching
Zustand — scan progress state (SSE updates)
Tailwind CSS — dark theme (#0d1117 GitHub dark equivalent)
Lucide React — icons
react-markdown — AI summaries
```

### Dashboard page
```
Header: ReconAI + [+ Add Target]

Target cards:
  Name + root domains
  Status pill: active | scanning (animated) | paused
  Stats: [8,473 assets] [12 findings] [3 takeover candidates]
  Last scan: "3 hours ago" | "Scanning — DNS phase 3,421/8,473"
  [View] [Scan Now]
```

### Target detail page — tabs
```
[Overview] [Assets] [Findings] [Changes]

OVERVIEW TAB:
  If scan running: live phase tracker
    Phase steps row: Subdomain ✓ | DNS ● (running) | HTTP ○ | ...
    Progress bar: "3,421 / 8,473"
    Last 20 progress messages scrolling
  
  Last scan summary:
    Stats grid: total | alive | new | takeovers | findings
    AI summary markdown

ASSETS TAB:
  Filter bar:
    [All] [Alive] [Takeover] [Admin] [Staging] [New]
    Cloud: [All ▼]  Score: [40+]  Source: [all ▼]
    Search: [subdomain filter...]
  
  Table:
    Subdomain | Score | Status | Cloud | Tech | Tags | Last seen
    
    Score column: colored bar (red 80+, orange 60+, yellow 40+, gray <40)
    Tags: colored chips (red=takeover, orange=admin, blue=api, etc.)
    Status: green dot (alive) / red dot (dead)
  
  Click row → side panel:
    Asset value (large, copyable)
    Interest score + score breakdown (tooltip)
    DNS section: A records, CNAME chain, NS, MX
    HTTP section: status, title, tech, redirect chain
    Takeover section (if candidate):
      Service, confidence, evidence
      Steps to verify (not exploit)
      Status: [Unverified ▼] → [Confirmed] [False Positive] [Reported]
    Tags + sources
    AI explanation (if scored)
    Relations (CNAME chain, shares infra with X others)

FINDINGS TAB:
  Sort by: AI priority score (default) | Severity | Created
  
  Finding card:
    Left border color by severity
    [TAKEOVER] [EXPOSED PANEL] etc. type badge
    Title
    Asset value (link to asset)
    Confidence + severity
    AI explanation paragraph
    Priority score: 87/100 + bounty likelihood: HIGH
    Verification steps (collapsed by default)
    [Mark as: ▼] [Add note]

CHANGES TAB:
  Timeline grouped by scan run date
  
  Change types with icons:
    ✦ NEW    api-old.company.com (first time seen, score: 72)
    ↕ CHANGED dev.company.com — CNAME changed: heroku → azure
    ✦ FINDING staging.company.com — takeover candidate detected
    ✕ GONE   legacy.company.com — no longer resolves
    ≈ CONTENT dashboard.company.com — response content changed
```

---

## DEPENDENCIES

### Backend (requirements.txt)
```
fastapi==0.111.0
uvicorn[standard]==0.29.0
sqlalchemy[asyncio]==2.0.30
asyncpg==0.29.0
alembic==1.13.1
arq==0.26.1
redis[asyncio]==5.0.4
pydantic==2.7.1
pydantic-settings==2.3.0
httpx==0.27.0
structlog==24.2.0
tenacity==8.3.0
PyYAML==6.0.1
```

### Frontend (package.json)
```json
{
  "dependencies": {
    "react": "^18.3.0",
    "react-dom": "^18.3.0",
    "react-router-dom": "^6.23.0",
    "@tanstack/react-query": "^5.40.0",
    "zustand": "^4.5.0",
    "axios": "^1.7.0",
    "tailwindcss": "^3.4.0",
    "lucide-react": "^0.400.0",
    "react-markdown": "^9.0.0",
    "typescript": "^5.4.0"
  }
}
```

---

## DOCKER COMPOSE

```yaml
version: "3.9"

services:
  api:
    build: ./backend
    ports: ["8000:8000"]
    volumes:
      - ./artifacts:/app/artifacts
    environment:
      - DATABASE_URL=postgresql+asyncpg://recon:recon@db:5432/reconai
      - REDIS_URL=redis://redis:6379
      - ARTIFACTS_PATH=/app/artifacts
      - ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY:-}
      - GEMINI_API_KEY=${GEMINI_API_KEY:-}       # optional alternative
      - CHAOS_API_KEY=${CHAOS_API_KEY:-}
      - GITHUB_TOKEN=${GITHUB_TOKEN:-}
      - SECURITYTRAILS_API_KEY=${SECURITYTRAILS_API_KEY:-}
      - VIRUSTOTAL_API_KEY=${VIRUSTOTAL_API_KEY:-}
      - CENSYS_API_ID=${CENSYS_API_ID:-}
      - CENSYS_API_SECRET=${CENSYS_API_SECRET:-}
    depends_on: [db, redis]
    command: uvicorn main:app --host 0.0.0.0 --port 8000 --reload

  worker:
    build: ./backend
    volumes:
      - ./artifacts:/app/artifacts
    environment:
      - DATABASE_URL=postgresql+asyncpg://recon:recon@db:5432/reconai
      - REDIS_URL=redis://redis:6379
      - ARTIFACTS_PATH=/app/artifacts
      - ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY:-}
      - GEMINI_API_KEY=${GEMINI_API_KEY:-}
      - CHAOS_API_KEY=${CHAOS_API_KEY:-}
      - GITHUB_TOKEN=${GITHUB_TOKEN:-}
      - SECURITYTRAILS_API_KEY=${SECURITYTRAILS_API_KEY:-}
      - VIRUSTOTAL_API_KEY=${VIRUSTOTAL_API_KEY:-}
      - CENSYS_API_ID=${CENSYS_API_ID:-}
      - CENSYS_API_SECRET=${CENSYS_API_SECRET:-}
    depends_on: [db, redis]
    command: python worker.py    # arq worker entrypoint

  db:
    image: postgres:16-alpine
    environment:
      POSTGRES_USER: recon
      POSTGRES_PASSWORD: recon
      POSTGRES_DB: reconai
    volumes: [postgres_data:/var/lib/postgresql/data]
    ports: ["5432:5432"]    # exposed for local psql inspection

  redis:
    image: redis:7-alpine
    ports: ["6379:6379"]

  frontend:
    build: ./frontend
    ports: ["3000:3000"]
    environment:
      - VITE_API_URL=http://localhost:8000

volumes:
  postgres_data:
```

---

## WORKER DOCKERFILE

```
Base: ubuntu:22.04
Install:
  Python 3.12 + pip
  Go 1.22 (for PD tools)
  subfinder, dnsx, httpx, assetfinder via go install
  Python dependencies

Build-time steps:
  Download fingerprints.json from can-i-take-over-xyz
  Store at /app/data/fingerprints.json

Startup (entrypoint.sh before python worker.py):
  Build ~/.config/subfinder/provider-config.yaml from env vars
  This is how subfinder uses SecurityTrails, Censys, VirusTotal etc.
  (Write only the keys that are present in env)
```

---

## BUILD ORDER

Each phase has a verifiable milestone. Do not start the next phase until
the milestone works end-to-end.

### Phase 1 — Foundation
```
1. docker-compose.yml with all 4 services
2. db/models.py — all tables
3. db/session.py — async engine
4. Alembic setup + initial migration
5. config.py — pydantic-settings loading env vars
6. main.py — FastAPI app
7. api/targets.py — CRUD
8. Frontend: target list page, create target form

MILESTONE: docker-compose up → create target in browser → see row in Postgres
```

### Phase 2 — First scan (crt.sh only, no ARQ yet)
```
9. recon/sources/crtsh.py
10. recon/normalizer.py — clean + dedup subdomains
11. recon/phases/subdomain.py — runs crtsh only for now
12. Hardcode scan as a direct API call (no ARQ yet — just await the function)
13. Asset upsert logic in Postgres
14. api/scans.py — POST trigger endpoint
15. Frontend: scan button, asset count updates on refresh

MILESTONE: Trigger scan → crt.sh subdomains appear in assets table
```

### Phase 3 — ARQ + progress streaming
```
16. worker.py — ARQ worker with run_scan function
17. recon/checkpoint.py — ScanPhase read/write
18. recon/orchestrator.py — phase loop with checkpoint check
19. recon/progress.py — Redis pub/sub publish
20. api/sse.py — SSE endpoint subscribing to Redis channel
21. Frontend: useSSE hook, live progress display

MILESTONE: Scan runs via ARQ worker, progress ticks in browser in real time
```

### Phase 4 — Full subdomain + DNS + HTTP
```
22. recon/sources/subfinder.py (with provider config writer)
23. recon/sources/wayback.py
24. recon/sources/chaos.py
25. recon/sources/github.py
26. storage/artifacts.py — write raw output to disk
27. recon/phases/dns.py — dnsx batch
28. recon/cloud_detect.py
29. recon/phases/http.py — httpx batch
30. AssetSnapshot creation in DNS phase
31. Frontend: assets table with filters, asset detail panel

MILESTONE: Full recon run — 5000+ subdomains, DNS enriched, HTTP probed,
           live progress, raw artifacts saved to disk
```

### Phase 5 — Takeover + scoring + tagging
```
32. recon/fingerprints.py — load fingerprints.json
33. recon/phases/takeover.py — CNAME detection + HTTP verify
34. recon/phases/tagging.py — pattern-based tags
35. recon/phases/scoring.py — heuristic scores
36. Finding creation for takeover candidates
37. Frontend: findings tab, takeover cards prominent

MILESTONE: Takeover candidates appear with evidence, assets have tags + scores
```

### Phase 6 — AI enrichment + changes + reports
```
38. intelligence/ai.py — all LLM calls (prioritize, explain, summarize)
39. recon/phases/ai.py — phase that calls AI for top-N findings
40. Change detection: diff current vs previous AssetSnapshot
41. api/changes.py — change feed endpoint
42. api/report.py — generate + retrieve
43. Frontend: changes tab, report viewer, AI explanations on findings

MILESTONE: Complete scan → AI-scored findings → changes feed → readable report
```

### Phase 7 — Scheduled rescans
```
44. ARQ cron job for periodic rescans
45. Configurable interval per target
46. Change-based finding generation (new/gone/changed assets)
47. Frontend: scan history, target last-scanned timestamps

MILESTONE: System rescans automatically, changes tracked across time
```

---

## CODING CONVENTIONS

```python
# Logging: structlog with consistent fields
import structlog
log = structlog.get_logger()
log.info("phase_started",
    scan_run_id=scan_run_id,
    target_id=target_id,
    phase="dns",
    subdomain_count=len(subdomains))

# All HTTP: httpx async, never requests
async with httpx.AsyncClient(timeout=30) as client:
    r = await client.get(url)

# All subprocesses: asyncio, never subprocess.run in async
proc = await asyncio.create_subprocess_exec(
    "dnsx", "-json", ...
    stdin=asyncio.subprocess.PIPE,
    stdout=asyncio.subprocess.PIPE,
)
stdout, _ = await asyncio.wait_for(proc.communicate(input_data), timeout=300)

# Postgres: SQLAlchemy async, explicit sessions
async with async_session() as session:
    result = await session.execute(select(Asset).where(...))

# Config: pydantic-settings, loaded once at startup
class Settings(BaseSettings):
    anthropic_api_key: str = ""
    github_token: str = ""
    # etc.
    model_config = SettingsConfigDict(env_file=".env")

settings = Settings()

# Never pass API keys through function arguments — use settings singleton
# Never print API keys in logs — structlog strips secrets if configured
```

---

## WHAT THE AGENTS MUST NEVER ADD

```
❌ LangGraph, LangChain, CrewAI, AutoGen — not needed, adds complexity
❌ Kubernetes, Helm, Terraform — this is a Docker Compose tool
❌ Pub/Sub, Cloud Tasks, Firestore — Postgres + Redis + ARQ handles it
❌ Unit tests, pytest fixtures, mocks — out of scope for this build phase
❌ Port scanning (naabu) — out of scope
❌ Nuclei active scanning — out of scope
❌ Any attempt to claim/register takeover targets — never, read-only only
❌ Multi-tenancy, user accounts, auth — single user, local tool
❌ Screenshot capture — postponed
❌ Webhook notifications, Slack/Discord — postponed
❌ GraphQL API — REST only
❌ gRPC — not needed
❌ Separate microservices — monolith only
```
