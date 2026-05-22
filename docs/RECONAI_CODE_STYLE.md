# RECONAI — CODING STYLE GUIDE
# Rules for this codebase specifically. Not a generic Python style guide.
# Every rule here exists because it prevents a real bug or keeps the system debuggable.

---

## PYTHON — GENERAL

```python
# Python version: 3.12
# Formatter: black (default settings, 88 char line length)
# Linter: ruff (default rules)
# No type: ignore comments — fix the type, not the warning

# Imports: stdlib → third-party → local, separated by blank line
import asyncio
import json
from datetime import datetime

import httpx
import structlog

from db.session import async_session
from db.models import Asset
```

**Naming:**
```python
# Files:         snake_case.py
# Classes:       PascalCase
# Functions:     snake_case
# Constants:     SCREAMING_SNAKE
# Private:       _leading_underscore (single — not double)
# DB models:     match table name singular: Asset, Target, Finding
# Phase functions: run_{phase_name}_phase(target_id, scan_run_id, root_domains, artifacts_dir)
# Source functions: run_{source_name}(domain, artifacts_dir) -> list[str]
```

---

## ASYNC RULES

```python
# ALL subprocess calls use asyncio — never subprocess.run() in async context
proc = await asyncio.create_subprocess_exec(
    "dnsx", "-json", "-silent",
    stdin=asyncio.subprocess.PIPE,
    stdout=asyncio.subprocess.PIPE,
    stderr=asyncio.subprocess.DEVNULL,   # suppress unless debugging
)
stdout, _ = await asyncio.wait_for(proc.communicate(input_data), timeout=300)

# ALL HTTP calls use httpx.AsyncClient — never requests, never httpx.get()
async with httpx.AsyncClient(timeout=30) as client:
    r = await client.get(url)

# Parallel work: asyncio.gather() — not ThreadPoolExecutor
results = await asyncio.gather(*[run_source(s, domain) for s in sources])

# Parallel work with concurrency limit: Semaphore
sem = asyncio.Semaphore(20)
async def bounded(item):
    async with sem:
        return await do_work(item)
results = await asyncio.gather(*[bounded(i) for i in items])

# Never block the event loop:
# BAD:  time.sleep(1)
# GOOD: await asyncio.sleep(1)
# BAD:  json.loads(huge_string)  inside tight loop — fine for small strings
# BAD:  open(file).read()        for large files — use aiofiles if needed
```

---

## DATABASE

```python
# Always use the async_session context manager from db/session.py
# Never create sessions manually, never use Session() directly

async with async_session() as session:
    result = await session.execute(select(Asset).where(Asset.target_id == tid))
    assets = result.scalars().all()

# Fetch by primary key: session.get() — not a SELECT query
asset = await session.get(Asset, asset_id)

# Upsert pattern for assets (PostgreSQL-specific):
from sqlalchemy.dialects.postgresql import insert as pg_insert
stmt = pg_insert(Asset).values(...).on_conflict_do_update(
    index_elements=["target_id", "asset_type", "value"],
    set_=dict(last_seen=now, ...),
)

# Always commit after writes — session does NOT auto-commit
session.add(obj)
await session.commit()

# Refresh after commit if you need the updated object returned
await session.refresh(obj)

# Never use session outside its context manager block
# BAD:
async with async_session() as session:
    obj = await session.get(Asset, id)
return obj  # session is closed here — obj may be detached

# GOOD: load what you need inside the block
async with async_session() as session:
    obj = await session.get(Asset, id)
    return obj.__dict__.copy()  # or a Pydantic model

# Query filters: use and_() for multiple conditions
from sqlalchemy import and_, select
stmt = select(Asset).where(and_(
    Asset.target_id == target_id,
    Asset.is_alive == True,
))

# Counts: use func.count() not len(results)
from sqlalchemy import func
count = (await session.execute(select(func.count(Asset.id)).where(...))).scalar_one()
```

---

## LOGGING

```python
# Use structlog everywhere — no print(), no logging.getLogger()
import structlog
log = structlog.get_logger()

# Every log call includes context fields — no bare string messages
# BAD:  log.info("Starting DNS phase")
# GOOD:
log.info("phase_started", phase="dns", scan_run_id=scan_run_id, target_id=target_id)

# Key names: snake_case, specific
log.info("source_complete",    source="crtsh",   count=847,    duration_s=3.2,  scan_run_id=1)
log.warning("source_timeout",  source="wayback", timeout_s=60, scan_run_id=1)
log.error("phase_failed",      phase="http",     error=str(e), scan_run_id=1)
log.debug("parse_error",       tool="dnsx",      line_num=42,  error=str(e))

# Log levels:
# debug   — per-line parse events, internal state (disabled in prod)
# info    — phase start/complete, source results, scan lifecycle
# warning — optional feature unavailable, retryable failures, degraded behavior
# error   — phase failed, required resource unavailable, unhandled exception

# Never log secrets — API keys, tokens, passwords
# BAD:  log.debug("config", api_key=settings.anthropic_api_key)
# GOOD: log.debug("config", api_key_set=bool(settings.anthropic_api_key))

# Include scan_run_id in every log call inside orchestrator/phase/source code
# It's the primary key for debugging a specific scan
```

---

## ERROR HANDLING

```python
# Sources: catch all exceptions, return []
# (source_runner.py wraps this, but individual sources should also be defensive)
async def run_crtsh(domain: str, artifacts_dir: str) -> list[str]:
    try:
        ...
        return subdomains
    except Exception as e:
        log.warning("crtsh_failed", domain=domain, error=str(e))
        return []

# Phases: let exceptions propagate to orchestrator
# Orchestrator catches them, marks phase failed, continues to next phase
# Do NOT catch exceptions at phase level unless you have a specific recovery action

# API routes: use HTTPException for user-facing errors
from fastapi import HTTPException
raise HTTPException(status_code=404, detail="Target not found")
raise HTTPException(status_code=409, detail="Scan already running")

# Never return {"error": "..."} — always raise HTTPException
# FastAPI serializes it correctly and sets the right HTTP status code

# LLM calls: catch at the task level, never let one batch failure cascade
try:
    scores = await prioritize_findings_batch(chunk)
    await write_scores(scores)
except Exception as e:
    log.warning("ai_batch_failed", chunk_size=len(chunk), error=str(e))
    # continue to next batch

# External HTTP: always set timeout, always handle httpx.TimeoutException
async with httpx.AsyncClient(timeout=30) as client:
    try:
        r = await client.get(url)
        r.raise_for_status()
    except httpx.TimeoutException:
        log.warning("http_timeout", url=url)
        return []
    except httpx.HTTPStatusError as e:
        log.warning("http_error", url=url, status=e.response.status_code)
        return []
```

---

## PYDANTIC

```python
# Use Pydantic v2 — not v1 syntax
# Request bodies for API routes
from pydantic import BaseModel, Field

class TargetCreate(BaseModel):
    name:         str         = Field(..., min_length=1, max_length=255)
    root_domains: list[str]   = Field(..., min_length=1)
    notes:        str         = ""

# PATCH bodies: all fields Optional with None default
class TargetUpdate(BaseModel):
    name:  str | None = None
    notes: str | None = None

# In route: exclude_none=True to get only provided fields
update_data = body.model_dump(exclude_none=True)

# Never use orm_mode or from_orm — use SQLAlchemy models directly in responses
# FastAPI will serialize them. Add model_config if needed:
from sqlalchemy.orm import DeclarativeBase
# SQLAlchemy 2.0 models serialize automatically with FastAPI
```

---

## CONFIGURATION

```python
# All config from environment via config.py Settings class
# Never os.environ.get() scattered through the codebase
# Never hardcoded URLs, timeouts, or limits in business logic

# Access config:
from config import settings
key = settings.anthropic_api_key

# Check capability before using optional feature:
from recon.capabilities import registry
if not registry.available("ai.llm"):
    return  # skip, don't raise

# Timeouts as named constants at top of file, not magic numbers
DNSX_TIMEOUT    = 300   # seconds per batch
HTTPX_TIMEOUT   = 600
SOURCE_TIMEOUT  = 60
```

---

## ARTIFACTS

```python
# Always use write_artifact() — never open() directly for artifact writes
# It handles missing directories and never raises

from recon.storage.artifacts import write_artifact, artifact_path

path = artifact_path(artifacts_dir, "dns", "dnsx.jsonl")
write_artifact(path, raw_output, scan_run_id)

# Artifact paths follow this structure exactly:
# {artifacts_base}/{target_id}/{scan_run_id}/{phase}/{filename}
# artifacts_base comes from settings.artifacts_path

# Read artifacts (debugging/reparse) — use open() directly, handle FileNotFoundError
try:
    with open(path) as f:
        content = f.read()
except FileNotFoundError:
    content = ""
```

---

## PHASE FUNCTIONS

All phase functions have this exact signature. Never deviate.

```python
async def run_{phase}_phase(
    target_id:    int,
    scan_run_id:  int,
    root_domains: list[str],
    artifacts_dir: str,
) -> dict:   # result summary dict written to ScanPhase.result_summary
```

Call `phase_started()` at the top and `phase_done()` at the bottom.
Raise on unrecoverable failure (orchestrator catches it).
Return partial results on degraded success.

```python
async def run_example_phase(target_id, scan_run_id, root_domains, artifacts_dir):
    await phase_started(scan_run_id, "example")

    # ... work ...

    result = {"processed": n, "errors": e}
    await phase_done(scan_run_id, "example", result)
    return result
```

---

## SOURCE FUNCTIONS

All source functions have this exact signature. Never deviate.

```python
async def run_{source}(domain: str, artifacts_dir: str) -> list[str]:
    # Returns list of subdomain strings
    # Never raises — return [] on any failure
    # Save raw output to artifacts_dir/{source}.{ext}
```

---

## PROGRESS EVENTS

```python
# Use helper functions from recon/progress.py — never publish raw Redis messages directly

from recon.progress import phase_started, phase_done, pub_progress, finding_created

# In a loop:
await pub_progress(scan_run_id, "dns", processed, total, f"DNS {processed}/{total}")

# Every 100 items in a tight loop — not every item (too much Redis traffic)
if processed % 100 == 0:
    await pub_progress(scan_run_id, "dns", processed, total)
```

---

## TYPESCRIPT / REACT

```typescript
// Strict TypeScript — no `any`, no `as unknown as X` unless unavoidable
// All API response shapes defined in types.ts — never inline type definitions in components

// Data fetching: TanStack Query only — no raw fetch/axios in components
const { data, isLoading } = useQuery({
  queryKey: ["assets", targetId, filters],
  queryFn: () => assetsApi.list(targetId, filters),
  staleTime: 30_000,
})

// State: useState for local UI state, Zustand only for cross-component scan progress
// Do not put API response data in Zustand — TanStack Query caches it

// Event handlers: named functions, not inline arrows for anything non-trivial
// BAD:  onClick={() => { doThingA(); doThingB(); setLoading(true); }}
// GOOD: const handleScanStart = useCallback(async () => { ... }, [deps])

// Tailwind: utility classes only — no CSS files, no styled-components, no css modules
// Color palette for this app:
//   bg-[#0d1117]    main background
//   bg-[#161b22]    card/panel background
//   border-gray-800 borders
//   text-gray-100   primary text
//   text-gray-400   secondary text
//   text-green-400  alive/success/brand
//   text-red-400    critical/error/takeover
//   text-orange-400 high severity
//   text-yellow-400 medium severity / staging
//   text-blue-400   low severity / info

// Severity border left: 4px solid
const SEVERITY_BORDER: Record<string, string> = {
  critical: "border-l-4 border-red-500",
  high:     "border-l-4 border-orange-500",
  medium:   "border-l-4 border-yellow-500",
  low:      "border-l-4 border-blue-500",
  info:     "border-l-4 border-gray-500",
}

// Font: font-mono throughout — this is a terminal-style tool, not a marketing page

// Component files: one component per file, PascalCase filename matches component name
// No default export barrel files (index.ts re-exports) — import directly
```

---

## WHAT NOT TO ADD

These patterns are banned. If you find yourself writing them, stop and reconsider.

```
❌ Abstract base classes for things with only one implementation
❌ Factory functions that return one type
❌ Config dataclasses that wrap Settings (just use Settings directly)
❌ Custom exception classes (use ValueError, RuntimeError with clear messages)
❌ Retry logic outside of tenacity decorators or source_runner.py
❌ Threading (use asyncio — this is an async codebase throughout)
❌ Global mutable state outside of capabilities.registry and _semaphore
❌ print() for any purpose — use structlog
❌ TODO comments — either implement it or don't add it
❌ Commented-out code blocks
❌ Functions longer than ~60 lines — split them
❌ Deeply nested if/else — use early returns
❌ any type annotations in TypeScript
❌ CSS files — Tailwind only
❌ localStorage or sessionStorage in frontend
```

---

## FILE LENGTH TARGETS

These are soft limits. Exceeding them is a signal to split, not a hard rule.

```
db/models.py         — any length (it's one file by design)
intelligence/ai.py   — any length (all LLM calls live here by design)
api/*.py routers     — under 150 lines each
recon/phases/*.py    — under 200 lines each
recon/sources/*.py   — under 80 lines each
components/*.tsx     — under 150 lines each
```

---

## COMMIT MESSAGE FORMAT

```
feat: add crtsh source executor
fix: handle empty dnsx output on unreachable hosts
fix: asset upsert merges sources array correctly
chore: update fingerprints.json
refactor: split http phase into probe and panel detection
```

No emoji. No ticket numbers. Present tense. Under 72 chars.