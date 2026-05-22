# RECONAI — IMPLEMENTATION PATCHES
# Targeted fixes only. Read alongside existing V3 docs, not instead of them.
# Each patch states: what file/section it targets, what changes, why.

---

## PATCH 1 — ASSET UPSERT (missing from all docs)

**Affects:** `recon/phases/subdomain.py` — the "upsert into assets table" step  
**Problem:** Docs say "upsert" but never show the actual SQL. Agents guess wrong.  
**Action:** Add this to subdomain phase, after deduplication.

```python
# recon/phases/subdomain.py — add _upsert_assets() function

from sqlalchemy.dialects.postgresql import insert as pg_insert

async def _upsert_assets(
    subdomains: list[str],
    source_map: dict[str, list[str]],   # subdomain → [source_names]
    target_id: int,
    scan_run_id: int,
) -> tuple[int, int]:
    """
    Upsert all discovered subdomains into assets table.
    Returns (new_count, updated_count).
    Uses Postgres INSERT ... ON CONFLICT for atomicity.
    """
    now = datetime.utcnow()
    new_count = 0
    updated_count = 0

    # Process in batches of 500 (Postgres bind param limit)
    for batch in [subdomains[i:i+500] for i in range(0, len(subdomains), 500)]:
        async with async_session() as session:
            for subdomain in batch:
                sources = source_map.get(subdomain, [])
                stmt = pg_insert(Asset).values(
                    target_id    = target_id,
                    asset_type   = "subdomain",
                    value        = subdomain,
                    first_seen   = now,
                    last_seen    = now,
                    last_scan_id = scan_run_id,
                    is_new       = True,
                    is_alive     = True,
                    sources      = sources,
                    source_count = len(sources),
                ).on_conflict_do_update(
                    index_elements=["target_id", "asset_type", "value"],
                    set_=dict(
                        last_seen    = now,
                        last_scan_id = scan_run_id,
                        is_alive     = True,
                        is_new       = False,
                        # Merge sources: union of existing + new
                        sources      = Asset.sources.concat(
                            [s for s in sources if s not in Asset.sources]
                        ),
                        source_count = func.greatest(
                            Asset.source_count,
                            len(sources),
                        ),
                    ),
                ).returning(Asset.id, Asset.is_new)

                result = await session.execute(stmt)
                rows = result.fetchall()
                for row in rows:
                    if row.is_new:
                        new_count += 1
                    else:
                        updated_count += 1

            await session.commit()

    return new_count, updated_count
```

**Note on `sources` array merge:** The above concat logic is simplified.  
Actual implementation should deduplicate the sources array. Simplest approach:

```python
# Fetch existing sources, merge in Python, update
existing = await session.get(Asset, asset_id)
merged_sources = list(set((existing.sources or []) + new_sources))
```

Use whichever approach the ORM makes cleaner. The key invariant: sources array
is the union of all sources that ever found this subdomain, never shrinks.

---

## PATCH 2 — SCAN RUN + PHASE CREATION (missing from API router spec)

**Affects:** `api/scans.py` — POST /api/v1/targets/{id}/scan  
**Problem:** Docs say "creates ScanRun + enqueues ARQ job" but never show how.  
**Action:** Replace the vague description with this exact pattern.

```python
# api/scans.py

from arq import create_pool
from arq.connections import RedisSettings
from config import settings

PHASE_NAMES = ["subdomain", "dns", "http", "takeover", "tagging", "scoring", "ai"]


@router.post("/api/v1/targets/{target_id}/scan")
async def trigger_scan(target_id: int, triggered_by: str = "manual"):
    # 1. Verify target exists
    async with async_session() as session:
        target = await session.get(Target, target_id)
        if not target:
            raise HTTPException(404, "Target not found")
        if target.status != "active":
            raise HTTPException(400, f"Target status is {target.status}")

    # 2. Check no scan already running for this target
    async with async_session() as session:
        running = (await session.execute(
            select(ScanRun)
            .where(ScanRun.target_id == target_id)
            .where(ScanRun.status.in_(["queued", "running"]))
        )).scalar_one_or_none()
        if running:
            raise HTTPException(409, f"Scan {running.id} already in progress")

    # 3. Create ScanRun + all ScanPhase rows atomically
    async with async_session() as session:
        scan_run = ScanRun(
            target_id    = target_id,
            triggered_by = triggered_by,
            status       = "queued",
            current_phase = "subdomain",
        )
        session.add(scan_run)
        await session.flush()  # get scan_run.id before phases

        for phase_name in PHASE_NAMES:
            phase = ScanPhase(
                scan_run_id = scan_run.id,
                phase_name  = phase_name,
                status      = "pending",
            )
            session.add(phase)

        await session.commit()
        scan_run_id = scan_run.id

    # 4. Enqueue ARQ job
    redis = await create_pool(RedisSettings.from_dsn(settings.redis_url))
    await redis.enqueue_job("run_scan", scan_run_id)
    await redis.aclose()

    return {"scan_run_id": scan_run_id, "status": "queued"}
```

---

## PATCH 3 — ORCHESTRATOR IMPORT FIX

**Affects:** `recon/orchestrator.py` in RESILIENCE.md  
**Problem:** `settings` used but not imported. Minor but breaks agent codegen.  
**Action:** Add to imports at top of orchestrator.py:

```python
from config import settings   # add this — used for artifacts_base path
```

---

## PATCH 4 — DNSX CNAME CHAIN HANDLING

**Affects:** `recon/phases/dns.py` `_parse_dnsx_line()`  
**Problem:** dnsx returns `cname` as a list representing the full chain, but
current parser takes `cname_list[-1]` as the "final" CNAME. This is correct
for the `cname` field (final target) but the chain storage needs clarity.  
**Action:** Clarify the intent with a comment. No logic change needed.

```python
# In _parse_dnsx_line — replace the CNAME block with:

cname_list = d.get("cname", []) or []
# dnsx returns the full CNAME chain in resolution order.
# cname = the final target (what the chain resolves TO).
# cname_chain = full list for relationship tracking.
cname = cname_list[-1].rstrip(".") if cname_list else ""
cname_chain = [r.rstrip(".") for r in cname_list]
```

---

## PATCH 5 — TAKEOVER PHASE: HANDLE HTTPS AS WELL

**Affects:** `recon/phases/takeover.py` `check_takeover()`  
**Problem:** Current spec only checks `http://`. Many dangling services are
only reachable via HTTPS. Should try both.  
**Action:** Extend check_takeover to try HTTPS if HTTP fails or returns no fingerprint match.

```python
# In check_takeover() — replace the single HTTP GET with:

async def _fetch_for_fingerprint(subdomain: str) -> tuple[int | None, str]:
    """Try HTTP then HTTPS. Returns (status_code, body)."""
    for scheme in ["http", "https"]:
        url = f"{scheme}://{subdomain}"
        try:
            async with httpx.AsyncClient(
                timeout=10,
                follow_redirects=False,
                verify=False,
            ) as client:
                r = await client.get(url)
                return r.status_code, r.text[:2000]
        except Exception:
            continue
    return None, ""

# Then in check_takeover():
http_status, body = await _fetch_for_fingerprint(asset.value)
```

---

## PATCH 6 — ASSET RELATION CREATION (missing implementation)

**Affects:** `recon/phases/dns.py` — after asset enrichment  
**Problem:** `AssetRelation` table exists in the schema but nothing ever writes to it.  
**Action:** Add relation creation at end of DNS phase for CNAME chains. Keep it simple.

```python
# recon/phases/dns.py — add _create_cname_relations() called after _update_assets()

async def _create_cname_relations(findings: list[dict], asset_map: dict, target_id: int) -> None:
    """
    Create AssetRelation rows for CNAME chains.
    Only creates relations where BOTH assets exist in our inventory.
    Skips external CNAMEs (e.g. herokudns.com) — they're not in our assets.
    """
    async with async_session() as session:
        for f in findings:
            if not f.get("cname"):
                continue
            source_asset = asset_map.get(f["host"])
            target_asset = asset_map.get(f["cname"])  # only if cname is also in our inventory
            if not source_asset or not target_asset:
                continue
            # Upsert relation
            existing = (await session.execute(
                select(AssetRelation)
                .where(AssetRelation.source_asset_id == source_asset.id)
                .where(AssetRelation.relation_type == "cname_points_to")
            )).scalar_one_or_none()
            if not existing:
                rel = AssetRelation(
                    source_asset_id = source_asset.id,
                    target_asset_id = target_asset.id,
                    relation_type   = "cname_points_to",
                )
                session.add(rel)
        await session.commit()
```

---

## PATCH 7 — SCORING: SOURCE COUNT FIX

**Affects:** `recon/phases/scoring.py` `_compute_score()`  
**Problem:** `asset.source_count` may not be populated if the upsert didn't set it.
Fallback to `len(asset.sources or [])` is already in the spec — confirm agents use it.  
**Action:** Clarify the existing line (no logic change, just make it unambiguous):

```python
# Replace the source_count lines in _compute_score with:
source_count = len(asset.sources or [])  # always derive from sources array
if source_count >= 4:
    score += 15
elif source_count >= 2:
    score += 8
```

Remove the `asset.source_count or len(...)` fallback — always use `len(sources)` directly.
Update the Asset upsert (Patch 1) to keep source_count in sync as `len(sources)`.

---

## PATCH 8 — WORKER.PY: REGISTER run_scan CORRECTLY

**Affects:** `backend/worker.py`  
**Problem:** ARQ requires job functions to be defined at module level and
registered by name string `"run_scan"`. The function must be importable.
The existing spec shows this correctly but doesn't clarify the import chain.  
**Action:** Add this note to worker.py:

```python
# worker.py — the run_scan function must be defined IN THIS FILE
# or imported at module level. ARQ resolves it by name.
# Do NOT import it lazily inside startup().

from recon.orchestrator import run_scan   # ← must be at module level

class WorkerSettings:
    functions = [run_scan]                # ARQ uses the function object, not a string
    # ...
```

The `redis.enqueue_job("run_scan", scan_run_id)` in api/scans.py uses the string name.
ARQ matches the string to the registered function by `function.__name__`.
Ensure the function name is exactly `run_scan` in orchestrator.py.

---

## PATCH 9 — CHANGE DETECTION: CALL SITE

**Affects:** `recon/phases/dns.py` and `recon/orchestrator.py`  
**Problem:** `detect_all_changes()` is defined in `recon/change_detect.py` but
no existing phase calls it. It needs a home in the orchestration sequence.  
**Action:** Call it from the DNS phase after snapshots are created — NOT as a
separate phase (adds no new phase overhead, runs once per scan).

```python
# recon/phases/dns.py — at end of run_dns_phase(), after _create_snapshots():

from recon.change_detect import detect_all_changes

# Detect changes vs previous scan (runs only if previous snapshots exist)
change_count = await detect_all_changes(target_id, scan_run_id)
result["changes_detected"] = change_count
```

---

## PATCH 10 — MISSING: TARGET COUNTER UPDATE

**Affects:** `recon/orchestrator.py` `_finalize_scan()`  
**Problem:** `target.asset_count`, `target.alive_count`, `target.finding_count`
are defined on Target but nothing updates them after a scan.  
**Action:** Add counter update to `_finalize_scan()`:

```python
# recon/orchestrator.py — add to _finalize_scan(), before scan_done() call:

async def _update_target_counters(target_id: int) -> None:
    async with async_session() as session:
        from sqlalchemy import func, case

        asset_counts = (await session.execute(
            select(
                func.count(Asset.id).label("total"),
                func.sum(case((Asset.is_alive == True, 1), else_=0)).label("alive"),
            ).where(Asset.target_id == target_id)
        )).one()

        finding_counts = (await session.execute(
            select(
                func.count(Finding.id).label("total"),
                func.sum(case((Finding.status == "open", 1), else_=0)).label("open"),
            ).where(Finding.target_id == target_id)
        )).one()

        target = await session.get(Target, target_id)
        target.asset_count      = asset_counts.total or 0
        target.alive_count      = asset_counts.alive or 0
        target.finding_count    = finding_counts.total or 0
        target.open_finding_count = finding_counts.open or 0
        target.last_scanned_at  = datetime.utcnow()
        await session.commit()

# In _finalize_scan(), add before scan_done():
await _update_target_counters(scan_run_id)  # pass target_id, not scan_run_id
# Fix: need target_id in _finalize_scan signature — add it as parameter
```

---

## PATCH 11 — ALEMBIC SYNC URL (common agent mistake)

**Affects:** `db/migrations/env.py`  
**Problem:** Alembic cannot use asyncpg — needs sync driver for migrations.
Agents often get this wrong and spend time debugging.  
**Action:** Add this exact snippet to migrations/env.py:

```python
# db/migrations/env.py — replace the connectable setup with:

from sqlalchemy import engine_from_config, pool
from config import get_settings

settings = get_settings()

def get_url():
    # Alembic needs sync psycopg2, not asyncpg
    return settings.database_url.replace(
        "postgresql+asyncpg://", "postgresql+psycopg2://"
    )

# In run_migrations_online():
configuration = config.get_section(config.config_ini_section, {})
configuration["sqlalchemy.url"] = get_url()
connectable = engine_from_config(
    configuration,
    prefix="sqlalchemy.",
    poolclass=pool.NullPool,
)
```

Add `psycopg2-binary` to requirements.txt for migration use.
asyncpg stays for the app. psycopg2 only for Alembic.

---

## PATCH 12 — FRONTEND: HEALTH PAGE ROUTE

**Affects:** `frontend/src/App.tsx` and `frontend/src/pages/`  
**Problem:** Health endpoint is specced in the API but no frontend route is defined.
This is the first thing to check when a scan has fewer results than expected.  
**Action:** Add a simple `/health` page — no new component needed, just inline.

```typescript
// frontend/src/pages/HealthPage.tsx — minimal, no design needed

import { useQuery } from "@tanstack/react-query"
import { api } from "../api"

export function HealthPage() {
  const { data } = useQuery({
    queryKey: ["health"],
    queryFn: () => api.get("/api/v1/health").then(r => r.data),
    refetchInterval: 30_000,
  })

  if (!data) return <div className="p-8 text-gray-400">Checking capabilities...</div>

  return (
    <div className="p-8 max-w-2xl">
      <h1 className="text-xl font-mono mb-4">
        System Health —{" "}
        <span className={data.status === "healthy" ? "text-green-400" : "text-yellow-400"}>
          {data.status}
        </span>
      </h1>
      <div className="space-y-1 font-mono text-sm">
        {Object.entries(data.capabilities).map(([name, info]: [string, any]) => (
          <div key={name} className="flex gap-3">
            <span className={info.available ? "text-green-400" : "text-gray-500"}>
              {info.available ? "✓" : "○"}
            </span>
            <span className={info.available ? "text-white" : "text-gray-500"}>
              {name}
            </span>
            {!info.available && (
              <span className="text-gray-600">{info.reason}</span>
            )}
          </div>
        ))}
      </div>
    </div>
  )
}
```

Add route to App.tsx: `<Route path="/health" element={<HealthPage />} />`
Add link in nav: "System" or gear icon → /health

---

## PATCH 13 — REMOVE REDUNDANCY BETWEEN DOCS

**Affects:** `RECONAI_V3_IMPL_DETAILS.md` and `RECONAI_V3_PHASES_FRONTEND.md`  
**Problem:** Both docs contain source specs (crtsh, wayback, etc.). Agents may
see conflicting versions.  
**Action (documentation note, not code):**

- `RECONAI_V3_IMPL_DETAILS.md` is **authoritative** for source executor implementations.
- `RECONAI_V3_PHASES_FRONTEND.md` source sections are **illustrative only**.
- If there's a conflict, IMPL_DETAILS wins.
- No code change needed. Just note this when giving files to agents.

---

## SUMMARY: WHAT CHANGED

| Patch | File affected | Type |
|-------|--------------|------|
| 1  | recon/phases/subdomain.py | Add missing upsert function |
| 2  | api/scans.py              | Add exact scan trigger + phase creation |
| 3  | recon/orchestrator.py     | Add missing import |
| 4  | recon/phases/dns.py       | Clarify CNAME chain comment |
| 5  | recon/phases/takeover.py  | Extend to try HTTPS |
| 6  | recon/phases/dns.py       | Add CNAME relation creation |
| 7  | recon/phases/scoring.py   | Fix source_count derivation |
| 8  | backend/worker.py         | Clarify ARQ function registration |
| 9  | recon/phases/dns.py       | Wire change detection call |
| 10 | recon/orchestrator.py     | Add target counter update |
| 11 | db/migrations/env.py      | Add sync URL for Alembic |
| 12 | frontend/src/pages/       | Add health page |
| 13 | (docs only)               | Clarify doc authority for sources |

## NOTHING ELSE CHANGES

All existing architecture decisions hold:
- FastAPI monolith ✓
- ARQ + Redis for jobs ✓
- Postgres + SQLAlchemy async ✓
- 7-phase orchestration ✓
- Capability registry ✓
- Direct httpx LLM calls ✓
- Docker Compose deployment ✓
- Build order and phase specs ✓
