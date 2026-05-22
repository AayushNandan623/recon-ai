# RECONAI — CODING AGENT SESSION GUIDE
# Which files to attach + exact prompt per session.
# Read the token budget note before starting.

---

## TOKEN BUDGET NOTE

You have limited agentic credits. Prioritize sessions in order.
Sessions 1–4 produce a working system. Sessions 5–6 add AI and UI.
Each session is independent — agent does not need previous session's context.

---

## FILE REFERENCE

| Short name | Full filename |
|------------|--------------|
| ARCH       | RECONAI_V3_ARCHITECTURE.md |
| RESILIENCE | RECONAI_V3_RESILIENCE.md |
| IMPL       | RECONAI_V3_IMPL_DETAILS.md |
| LLM        | RECONAI_V3_LLM_GUIDE.md |
| PHASES     | RECONAI_V3_PHASES_FRONTEND.md |
| P1         | RECONAI_V3_PATCHES.md |
| P2         | RECONAI_V3_PATCHES_2.md |
| P3         | RECONAI_V3_PATCHES_3.md |

---

## SESSION 1 — Foundation (DB + API shell + Docker)

**Attach:** ARCH, P2

**Prompt:**
```
You are implementing a recon intelligence platform. Read both attached documents fully before writing any code.

Implement exactly the following from the BUILD CHECKLIST in ARCH:
- docker-compose.yml (all 4 services: api, worker, db, redis)
- backend/db/models.py (use the exact SQLAlchemy implementation in P2 GAP 1)
- backend/db/session.py
- backend/config.py
- backend/main.py (use P2 GAP 8)
- backend/api/targets.py (use P2 GAP 6)
- backend/api/health.py (capability registry stub — just returns {"status":"healthy"} for now)
- Alembic setup with initial migration (use the sync URL pattern in ARCH PATCH 11)

Rules:
- Use SQLAlchemy async with asyncpg
- Use Pydantic v2 for request bodies
- No auth, no tests, no extra abstractions
- All imports must resolve — no placeholder imports

Stop when: docker-compose up runs cleanly and POST /api/v1/targets creates a row in Postgres.
```

---

## SESSION 2 — ARQ Worker + First Scan + SSE

**Attach:** ARCH, RESILIENCE, P1, P2, P3

**Prompt:**
```
You are continuing implementation of a recon intelligence platform. Read all attached documents before writing code.

The foundation (models, docker-compose, targets API) is already built. Implement:

1. backend/recon/capabilities.py (use RESILIENCE exactly — build_registry function)
2. backend/recon/progress.py (use PHASES — Redis pub/sub publisher)
3. backend/recon/checkpoint.py (use PHASES — ScanPhase read/write)
4. backend/recon/normalizer.py (use IMPL — deduplicate_subdomains)
5. backend/recon/sources/crtsh.py (use IMPL)
6. backend/recon/sources/wayback.py (use IMPL)
7. backend/recon/source_runner.py (use RESILIENCE — fault-isolated wrapper)
8. backend/recon/phases/subdomain.py (use RESILIENCE + P1 PATCH 1 for upsert)
9. backend/recon/orchestrator.py (use RESILIENCE — phase loop with checkpoint)
10. backend/worker.py (use ARCH + P2 GAP 7 for cron)
11. backend/api/scans.py (use P2 GAP 2 for POST trigger + GAP 9 for GET endpoints)
12. backend/api/sse.py (use PHASES)

Rules:
- Every source runs inside run_source_safely() from source_runner.py — no exceptions
- ARQ job function must be named run_scan and imported at module level in worker.py
- SSE uses Redis pub/sub, not WebSocket
- No LLM calls in this session

Stop when: trigger scan via POST, see subdomain count in Postgres, SSE stream delivers progress events to curl.
Test with: curl -N http://localhost:8000/api/v1/scans/1/stream
```

---

## SESSION 3 — Full Sources + DNS + HTTP

**Attach:** ARCH, RESILIENCE, IMPL, P1, P3

**Prompt:**
```
You are continuing implementation of a recon intelligence platform. Read all attached documents before writing code.

Sessions 1-2 are complete (models, ARQ worker, crtsh source, SSE streaming). Implement:

1. backend/entrypoint.sh (use P3 GAP 16 — writes subfinder config from env, downloads fingerprints)
2. backend/Dockerfile (Ubuntu + Go + PD tools, use IMPL worker Dockerfile spec)
3. backend/Dockerfile.api (python:3.12-slim only, use P3 GAP 16)
4. backend/recon/sources/subfinder.py (use P3 GAP 12 — write_provider_config + run_subfinder)
5. backend/recon/sources/assetfinder.py (use P3 GAP 13)
6. backend/recon/sources/chaos.py (use IMPL)
7. backend/recon/sources/github.py (use IMPL)
8. backend/recon/cloud_detect.py (use P3 GAP 11)
9. backend/recon/phases/dns.py (use PHASES — dnsx batch, asset update, snapshots, P1 PATCH 4, PATCH 6, PATCH 9)
10. backend/recon/phases/http.py (use PHASES — httpx batch, panel detection, response hash)
11. backend/api/assets.py (use P2 GAP 2 — full filterable query)

Rules:
- All sources registered in SOURCES dict in subdomain.py with capability names
- write_provider_config() called in startup() in worker.py, not in entrypoint only
- dnsx and httpx run via asyncio.create_subprocess_exec, never subprocess.run
- Asset upsert uses INSERT ... ON CONFLICT (P1 PATCH 1)
- AssetSnapshot created after every DNS enrichment

Stop when: full scan run produces assets with a_records, cloud_provider, http_status, technologies populated.
```

---

## SESSION 4 — Takeover + Tagging + Scoring

**Attach:** ARCH, RESILIENCE, IMPL, PHASES, P1

**Prompt:**
```
You are continuing implementation of a recon intelligence platform. Read all attached documents before writing code.

Sessions 1-3 are complete (sources, DNS, HTTP phases working). Implement:

1. backend/recon/fingerprints.py (use IMPL — load fingerprints.json, find_matching_fingerprint)
2. backend/recon/phases/takeover.py (use IMPL — CNAME check + HTTP verify, P3 PATCH 5 for HTTPS fallback)
3. backend/recon/phases/tagging.py (use PHASES — all TAG_RULES, exact patterns)
4. backend/recon/phases/scoring.py (use PHASES — heuristic scoring, P1 PATCH 7 for source_count)
5. backend/recon/change_detect.py (use PHASES — diff snapshots, create change findings)
6. backend/api/findings.py (use P2 GAP 3)
7. backend/api/changes.py (use P2 GAP 4)
8. backend/recon/orchestrator.py update: add _update_target_counters (P1 PATCH 10)

Rules:
- Takeover phase: HTTP GET only, never POST, never claim anything
- Takeover findings use INSERT ... ON CONFLICT (target_id, asset_id, finding_type)
- change_detect.py called from dns.py after snapshots created (P1 PATCH 9)
- Scoring uses len(asset.sources or []) directly, not source_count field (P1 PATCH 7)
- fingerprints.json loaded from /app/data/fingerprints.json

Stop when: scan produces Finding rows for takeover candidates with evidence, assets have tags and interest_score populated.
```

---

## SESSION 5 — AI Enrichment + Reports

**Attach:** LLM, P1, P2, P3

**Prompt:**
```
You are continuing implementation of a recon intelligence platform. Read all attached documents before writing code.

Sessions 1-4 are complete (full recon pipeline, findings in DB). Implement:

1. backend/intelligence/ai.py (use P3 GAP 10 exactly — all 4 functions, both model callers)
2. backend/recon/phases/ai.py (use RESILIENCE ai phase — batch scoring, explain takeovers, summary)
3. backend/api/report.py (use P2 GAP 5)

Rules:
- AI phase checks registry.available("ai.llm") first — skips entirely if no key
- prioritize_findings_batch: Gemini if available, else Claude, else raise
- explain_takeover: Claude only, returns None if no Claude key
- generate_scan_summary: builds scan_stats dict from DB before calling AI
- All LLM failures are caught per-task — one failure never stops others
- generate_full_report falls back to _plaintext_report if Claude unavailable
- Report endpoint triggers background task, returns immediately

Stop when: completed scan shows AI priority scores on findings, ai_summary populated on scan_run. Verify AI phase skips cleanly when ANTHROPIC_API_KEY is unset.
```

---

## SESSION 6 — React Frontend

**Attach:** ARCH, PHASES, P3

**Prompt:**
```
You are building the React frontend for a recon intelligence platform. Read all attached documents before writing code.

The backend API is complete. Build the frontend per the component specs in PHASES and types in P3.

Implement in this order:
1. frontend/package.json (use ARCH dependencies — React 18, TanStack Query v5, Zustand, Tailwind, Lucide)
2. frontend/src/types.ts (use P3 GAP 14 exactly — complete type file)
3. frontend/src/api.ts (use P3 GAP 14)
4. frontend/src/hooks/useSSE.ts (use P3 GAP 14)
5. frontend/src/App.tsx (use P3 GAP 15)
6. frontend/src/pages/Dashboard.tsx (target cards, scan now button, live scan indicator)
7. frontend/src/pages/TargetDetail.tsx (4 tabs: Overview, Assets, Findings, Changes)
8. frontend/src/pages/HealthPage.tsx (use PHASES — capability list display)
9. frontend/src/components/ScanProgress.tsx (SSE consumer, phase steps, progress bar)
10. frontend/src/components/AssetTable.tsx (filterable table per PHASES spec)
11. frontend/src/components/FindingCard.tsx (severity border colors, AI score, status dropdown)
12. frontend/src/components/AssetDetailPanel.tsx (side drawer, DNS + HTTP + takeover sections)
13. frontend/Dockerfile (nginx serving Vite build)

Rules:
- Dark theme: bg-[#0d1117], font-mono throughout
- No CSS files — Tailwind utility classes only
- TanStack Query for all API calls — no raw fetch/axios in components
- SSE via native EventSource in useSSE hook
- Severity colors: critical=red-500, high=orange-500, medium=yellow-500, low=blue-500, info=gray-500
- Takeover findings get red left border + "TAKEOVER" badge
- AssetDetailPanel opens as side drawer on row click, no page navigation
- Finding status updates call PATCH /api/v1/findings/{id} immediately on change

Stop when: docker-compose up shows working UI at localhost:3000, can create target, trigger scan, see live progress, view findings with AI scores.
```

---

## QUICK REFERENCE — IF A SESSION FAILS

If an agent gets stuck or produces broken code mid-session, restart the session with:

```
Previous attempt failed. Ignore any prior code. Start fresh from the spec.
[paste same files + same prompt]
Focus only on [specific failing component].
```

Do not try to patch a broken agent output — restart the session scoped to just the broken file.

---

## MINIMUM VIABLE BUILD (if credits are very limited)

Sessions 1 + 2 + 4 give you: working subdomain discovery, DB storage, takeover detection, findings.
Skip session 3 (fewer sources) and session 5 (no AI) and session 6 (no UI — use API directly).
Add sessions 3, 5, 6 later when credits allow.
