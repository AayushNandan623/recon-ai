# RECONAI — RESILIENCE & GRACEFUL DEGRADATION
# Every optional thing must fail independently and silently.
# A partial scan is always better than a failed scan.
# This file is authoritative for all error handling, capability checks,
# timeout isolation, partial success logic, and health reporting.

---

## CORE PRINCIPLE

The system has two categories of components:

**REQUIRED** — scan cannot proceed without these:
- Postgres connection
- Redis connection
- At least one subdomain source (crt.sh — requires no key)

**OPTIONAL** — missing or failed → log warning → continue:
- Every API-keyed source (GitHub, Chaos, VirusTotal, etc.)
- AI phase (no key → phase skipped, scan still completes)
- Artifact storage (failure → scan continues without saving files)
- Individual tool binaries (subfinder missing → skip subfinder, use others)
- Individual recon sources (one fails → others continue)
- Individual finding parsers (one bad JSON → skip that finding, continue)

**Rule:** if it requires an API key, a binary, or a network call to a
third-party service → it is optional and must never crash the scan.

---

## CAPABILITY REGISTRY

Single source of truth for what is available at runtime.
Built at worker startup. Consulted before each phase and source.

```python
# recon/capabilities.py

import asyncio
import shutil
import structlog
from dataclasses import dataclass, field
from typing import Callable, Awaitable

from config import settings

log = structlog.get_logger()


@dataclass
class Capability:
    name: str
    available: bool
    reason: str        # why available or not — shown in health endpoint
    optional: bool     # if False and not available, startup should warn loudly


# ── Registry ──────────────────────────────────────────────────────────────

class CapabilityRegistry:
    """
    Checked at worker startup and before each phase.
    All checks are independent — one failure never affects others.
    """

    def __init__(self):
        self._caps: dict[str, Capability] = {}

    def register(self, cap: Capability) -> None:
        self._caps[cap.name] = cap

    def available(self, name: str) -> bool:
        cap = self._caps.get(name)
        return cap.available if cap else False

    def get(self, name: str) -> Capability | None:
        return self._caps.get(name)

    def all(self) -> list[Capability]:
        return list(self._caps.values())

    def summary(self) -> dict:
        return {
            cap.name: {"available": cap.available, "reason": cap.reason}
            for cap in self._caps.values()
        }

    def available_sources(self) -> list[str]:
        """Return list of subdomain source names that are ready."""
        return [
            name for name, cap in self._caps.items()
            if name.startswith("source.") and cap.available
        ]


# Global registry — built once at worker startup
registry = CapabilityRegistry()


# ── Checks ────────────────────────────────────────────────────────────────

def _check_binary(binary_name: str) -> Capability:
    path = shutil.which(binary_name)
    return Capability(
        name=f"binary.{binary_name}",
        available=path is not None,
        reason=f"found at {path}" if path else f"{binary_name} not in PATH",
        optional=True,
    )


def _check_api_key(key_name: str, env_value: str, source_name: str) -> Capability:
    available = bool(env_value and env_value.strip())
    return Capability(
        name=f"source.{source_name}",
        available=available,
        reason=f"{key_name} configured" if available else f"{key_name} not set — source disabled",
        optional=True,
    )


async def _check_http_reachable(url: str, name: str, timeout: float = 5.0) -> Capability:
    """Check if a no-auth HTTP API is reachable. Non-blocking."""
    import httpx
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            r = await client.get(url)
            ok = r.status_code < 500
            return Capability(
                name=f"source.{name}",
                available=ok,
                reason=f"reachable (HTTP {r.status_code})" if ok else f"returned HTTP {r.status_code}",
                optional=True,
            )
    except Exception as e:
        return Capability(
            name=f"source.{name}",
            available=False,
            reason=f"unreachable: {type(e).__name__}",
            optional=True,
        )


async def build_registry() -> CapabilityRegistry:
    """
    Run all capability checks in parallel at startup.
    Takes ~3–5 seconds total (network checks run concurrently).
    Never raises — all failures are captured as unavailable capabilities.
    """
    log.info("capability_check_starting")

    # Binary checks (synchronous, fast)
    for binary in ["subfinder", "dnsx", "httpx", "assetfinder"]:
        registry.register(_check_binary(binary))

    # API key checks (synchronous, just reads env)
    registry.register(_check_api_key("GITHUB_TOKEN",            settings.github_token,            "github"))
    registry.register(_check_api_key("CHAOS_API_KEY",           settings.chaos_api_key,           "chaos"))
    registry.register(_check_api_key("VIRUSTOTAL_API_KEY",      settings.virustotal_api_key,      "virustotal"))
    registry.register(_check_api_key("SECURITYTRAILS_API_KEY",  settings.securitytrails_api_key,  "securitytrails"))
    registry.register(_check_api_key("CENSYS_API_ID",           settings.censys_api_id,           "censys"))
    registry.register(_check_api_key("URLSCAN_API_KEY",         settings.urlscan_api_key,         "urlscan"))
    registry.register(_check_api_key("SHODAN_KEY",              settings.shodan_key,              "shodan"))

    # AI capability
    has_llm = bool(settings.anthropic_api_key or settings.gemini_api_key)
    registry.register(Capability(
        name="ai.llm",
        available=has_llm,
        reason="API key configured" if has_llm else "no ANTHROPIC_API_KEY or GEMINI_API_KEY — AI phase will be skipped",
        optional=True,
    ))

    # Artifact storage check (can we write to artifacts path?)
    registry.register(_check_artifact_storage())

    # No-auth HTTP sources — check reachability in parallel
    network_checks = await asyncio.gather(
        _check_http_reachable("https://crt.sh/?q=test.com&output=json&limit=1", "crtsh"),
        _check_http_reachable("http://web.archive.org/cdx/search/cdx?url=test.com&limit=1", "wayback"),
        return_exceptions=True,
    )
    for check in network_checks:
        if isinstance(check, Capability):
            registry.register(check)
        # if Exception, source is already registered as unavailable by _check_http_reachable

    # Log summary
    available_count = sum(1 for c in registry.all() if c.available)
    total_count = len(registry.all())
    log.info("capability_check_complete",
        available=available_count,
        total=total_count,
        sources=registry.available_sources(),
    )

    # Warn about any unavailable non-optional capabilities
    for cap in registry.all():
        if not cap.available and not cap.optional:
            log.error("required_capability_missing", name=cap.name, reason=cap.reason)
        elif not cap.available:
            log.info("optional_capability_unavailable", name=cap.name, reason=cap.reason)

    return registry


def _check_artifact_storage() -> Capability:
    import os
    path = settings.artifacts_path
    try:
        os.makedirs(path, exist_ok=True)
        test_file = os.path.join(path, ".write_test")
        with open(test_file, "w") as f:
            f.write("ok")
        os.remove(test_file)
        return Capability(
            name="storage.artifacts",
            available=True,
            reason=f"writable at {path}",
            optional=True,
        )
    except Exception as e:
        return Capability(
            name="storage.artifacts",
            available=False,
            reason=f"not writable: {e}",
            optional=True,
        )
```

---

## SOURCE EXECUTOR — FAULT-ISOLATED WRAPPER

Every source runs inside this wrapper. It enforces timeout isolation,
catches all exceptions, and returns an empty list on any failure.
The scan continues regardless.

```python
# recon/source_runner.py

import asyncio
import time
import structlog
from typing import Callable, Awaitable

log = structlog.get_logger()

# Per-source timeouts (seconds). Sources that make many requests get more time.
SOURCE_TIMEOUTS = {
    "subfinder":      300,   # 5 min — makes many API calls internally
    "assetfinder":    60,
    "crtsh":          30,
    "wayback":        60,
    "chaos":          30,
    "github":         120,   # multiple search queries with rate limit sleeps
    "securitytrails": 30,
    "virustotal":     30,
    "censys":         30,
    "urlscan":        30,
}
DEFAULT_TIMEOUT = 60


async def run_source_safely(
    source_name: str,
    source_fn: Callable[..., Awaitable[list[str]]],
    domain: str,
    artifacts_dir: str,
    scan_run_id: int,
) -> tuple[str, list[str]]:
    """
    Run a single recon source with full fault isolation.

    Returns (source_name, subdomains_list).
    On ANY failure: logs warning, returns (source_name, []).
    Never raises. Never crashes the scan.

    Isolation guarantees:
    - Timeout: enforced per source via asyncio.wait_for
    - Exceptions: all caught and logged
    - Artifacts failure: caught separately, scan continues without file
    - Network errors: caught as generic exceptions
    """
    timeout = SOURCE_TIMEOUTS.get(source_name, DEFAULT_TIMEOUT)
    start = time.monotonic()

    try:
        results = await asyncio.wait_for(
            source_fn(domain, artifacts_dir),
            timeout=timeout,
        )
        elapsed = time.monotonic() - start
        log.info("source_complete",
            source=source_name,
            domain=domain,
            count=len(results),
            duration_s=round(elapsed, 1),
            scan_run_id=scan_run_id,
        )
        return source_name, results

    except asyncio.TimeoutError:
        elapsed = time.monotonic() - start
        log.warning("source_timeout",
            source=source_name,
            domain=domain,
            timeout_s=timeout,
            elapsed_s=round(elapsed, 1),
            scan_run_id=scan_run_id,
        )
        return source_name, []

    except Exception as e:
        elapsed = time.monotonic() - start
        log.warning("source_failed",
            source=source_name,
            domain=domain,
            error=str(e),
            error_type=type(e).__name__,
            duration_s=round(elapsed, 1),
            scan_run_id=scan_run_id,
        )
        return source_name, []
```

---

## SUBDOMAIN PHASE — MULTI-SOURCE WITH PARTIAL RESULTS

```python
# recon/phases/subdomain.py

import asyncio
import structlog
from recon.capabilities import registry
from recon.source_runner import run_source_safely
from recon.normalizer import deduplicate_subdomains
from recon.progress import phase_started, phase_done, progress as pub_progress
from recon.sources.crtsh import run_crtsh
from recon.sources.wayback import run_wayback
from recon.sources.subfinder import run_subfinder
from recon.sources.assetfinder import run_assetfinder
from recon.sources.chaos import run_chaos
from recon.sources.github import run_github_dork

log = structlog.get_logger()

# Map: source_name → (function, capability_name)
# Capability name is checked in registry before running.
SOURCES = {
    "crtsh":       (run_crtsh,        "source.crtsh"),        # no key required
    "wayback":     (run_wayback,      "source.wayback"),       # no key required
    "subfinder":   (run_subfinder,    "binary.subfinder"),     # binary required
    "assetfinder": (run_assetfinder,  "binary.assetfinder"),   # binary required
    "chaos":       (run_chaos,        "source.chaos"),         # key required
    "github":      (run_github_dork,  "source.github"),        # key required
}


async def run_subdomain_phase(
    target_id: int,
    scan_run_id: int,
    root_domains: list[str],
    artifacts_dir: str,
) -> dict:
    """
    Discover subdomains for all root domains.

    Resilience behavior:
    - Only runs sources that are available per registry
    - Each source runs in parallel, isolated — one failure never stops others
    - If ALL sources fail: returns empty list, phase marked partial_success
    - If SOME sources fail: uses results from successful ones
    - Minimum viable: crtsh works with no config, so there's always one source

    Returns: {
        subdomains: list[str],          # deduplicated
        source_results: {name: count},  # per-source discovery counts
        sources_attempted: int,
        sources_succeeded: int,
        sources_skipped: int,           # due to missing capability
        sources_failed: int,            # ran but raised error or timed out
    }
    """
    await phase_started(scan_run_id, "subdomain")

    # Determine which sources to run
    runnable = {
        name: fn
        for name, (fn, cap_name) in SOURCES.items()
        if registry.available(cap_name)
    }
    skipped = [name for name in SOURCES if name not in runnable]

    if skipped:
        log.info("subdomain_sources_skipped",
            skipped=skipped,
            reason="capability unavailable",
            scan_run_id=scan_run_id,
        )

    if not runnable:
        log.error("subdomain_no_sources_available",
            scan_run_id=scan_run_id,
            message="All subdomain sources unavailable. Check capabilities.",
        )
        return {
            "subdomains": [],
            "source_results": {},
            "sources_attempted": 0,
            "sources_succeeded": 0,
            "sources_skipped": len(skipped),
            "sources_failed": 0,
        }

    # Run all root domains × all sources in parallel
    tasks = [
        run_source_safely(name, fn, domain, f"{artifacts_dir}/subdomain", scan_run_id)
        for domain in root_domains
        for name, fn in runnable.items()
    ]

    results = await asyncio.gather(*tasks)  # never raises — run_source_safely guarantees it

    # Aggregate
    source_results: dict[str, list[str]] = {}
    for source_name, subdomains in results:
        source_results.setdefault(source_name, [])
        source_results[source_name].extend(subdomains)

    all_subdomains = [s for subs in source_results.values() for s in subs]
    deduplicated = deduplicate_subdomains(all_subdomains, root_domains)

    sources_succeeded = sum(1 for subs in source_results.values() if subs)
    sources_failed    = sum(1 for subs in source_results.values() if not subs)

    log.info("subdomain_phase_complete",
        total_unique=len(deduplicated),
        sources_succeeded=sources_succeeded,
        sources_failed=sources_failed,
        sources_skipped=len(skipped),
        per_source={k: len(v) for k, v in source_results.items()},
        scan_run_id=scan_run_id,
    )

    await phase_done(scan_run_id, "subdomain", {
        "count": len(deduplicated),
        "sources_succeeded": sources_succeeded,
        "sources_failed": sources_failed,
    })

    return {
        "subdomains": deduplicated,
        "source_results": {k: len(v) for k, v in source_results.items()},
        "sources_attempted": len(runnable),
        "sources_succeeded": sources_succeeded,
        "sources_skipped": len(skipped),
        "sources_failed": sources_failed,
    }
```

---

## FINDING PARSER — FAULT-TOLERANT

Each line from a tool's JSONL output is parsed independently.
One malformed line never stops the rest from being processed.

```python
# recon/parser_utils.py

import json
import structlog

log = structlog.get_logger()


def parse_jsonl_safely(
    raw_output: str,
    parser_fn,        # fn(dict) -> dict | None
    tool_name: str,
    scan_run_id: int,
) -> list[dict]:
    """
    Parse JSONL output line by line.
    Each line is independent — failures don't propagate.

    parser_fn receives a parsed dict and returns a normalized finding dict,
    or None to skip this line (not an error — just not interesting).

    Returns list of successfully parsed findings.
    """
    findings = []
    parse_errors = 0
    skip_count = 0

    for line_num, line in enumerate(raw_output.strip().splitlines(), 1):
        line = line.strip()
        if not line:
            continue

        # Step 1: JSON parse
        try:
            raw_dict = json.loads(line)
        except json.JSONDecodeError as e:
            parse_errors += 1
            if parse_errors <= 3:  # only log first 3 to avoid spam
                log.debug("jsonl_parse_error",
                    tool=tool_name,
                    line_num=line_num,
                    error=str(e),
                    scan_run_id=scan_run_id,
                )
            continue

        # Step 2: normalize through parser function
        try:
            result = parser_fn(raw_dict)
            if result is None:
                skip_count += 1
                continue
            findings.append(result)
        except Exception as e:
            parse_errors += 1
            if parse_errors <= 3:
                log.debug("finding_normalize_error",
                    tool=tool_name,
                    line_num=line_num,
                    error=str(e),
                    error_type=type(e).__name__,
                    scan_run_id=scan_run_id,
                )
            continue

    if parse_errors > 0:
        log.info("parse_errors_summary",
            tool=tool_name,
            parse_errors=parse_errors,
            findings_parsed=len(findings),
            lines_skipped=skip_count,
            scan_run_id=scan_run_id,
        )

    return findings
```

---

## ARTIFACT WRITER — NON-BLOCKING FAILURE

Artifact storage failures never stop the scan.

```python
# recon/storage/artifacts.py

import os
import json
import structlog

log = structlog.get_logger()


def ensure_dir(path: str) -> bool:
    """Create directory. Returns False if it fails — caller handles gracefully."""
    try:
        os.makedirs(path, exist_ok=True)
        return True
    except Exception as e:
        log.warning("artifact_dir_create_failed", path=path, error=str(e))
        return False


def write_artifact(path: str, content: str, scan_run_id: int) -> bool:
    """
    Write raw content to artifact file.
    Returns True on success, False on failure.
    NEVER raises. Scan continues either way.
    """
    try:
        dir_path = os.path.dirname(path)
        os.makedirs(dir_path, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        return True
    except Exception as e:
        log.warning("artifact_write_failed",
            path=path,
            error=str(e),
            scan_run_id=scan_run_id,
        )
        return False


def write_json_artifact(path: str, data, scan_run_id: int) -> bool:
    return write_artifact(path, json.dumps(data, indent=2), scan_run_id)


def artifact_path(base: str, *parts: str) -> str:
    """Build artifact path. Never creates directories here."""
    return os.path.join(base, *parts)


# Usage pattern in source executors:
#
# raw_output = await run_tool(...)
# write_artifact(
#     artifact_path(artifacts_dir, "subdomain", "subfinder.txt"),
#     raw_output,
#     scan_run_id,
# )
# # If write fails: warning logged, raw_output still in memory, processing continues
```

---

## ORCHESTRATOR — PHASE SKIP STATES AND PARTIAL SUCCESS

```python
# recon/orchestrator.py

import asyncio
import time
import structlog
from datetime import datetime

from db.session import async_session
from db.models import ScanRun, ScanPhase, Target
from recon.checkpoint import (
    get_phase, mark_phase_running, mark_phase_complete,
    mark_phase_failed, mark_phase_skipped,
)
from recon.capabilities import registry
from recon.progress import phase_started, phase_done, scan_done, scan_error
from recon.phases.subdomain import run_subdomain_phase
from recon.phases.dns import run_dns_phase
from recon.phases.http import run_http_phase
from recon.phases.takeover import run_takeover_phase
from recon.phases.tagging import run_tagging_phase
from recon.phases.scoring import run_scoring_phase
from recon.phases.ai import run_ai_phase

log = structlog.get_logger()

# Phase definitions: name, function, can_skip_if
# can_skip_if: callable(registry) → bool — returns True if phase should be skipped
PHASES = [
    {
        "name": "subdomain",
        "fn": run_subdomain_phase,
        "can_skip": lambda r: False,      # always required
        "skip_reason": None,
    },
    {
        "name": "dns",
        "fn": run_dns_phase,
        "can_skip": lambda r: False,
        "skip_reason": None,
    },
    {
        "name": "http",
        "fn": run_http_phase,
        "can_skip": lambda r: not r.available("binary.httpx"),
        "skip_reason": "httpx binary not available",
    },
    {
        "name": "takeover",
        "fn": run_takeover_phase,
        "can_skip": lambda r: False,      # uses fingerprints.json, no binary needed
        "skip_reason": None,
    },
    {
        "name": "tagging",
        "fn": run_tagging_phase,
        "can_skip": lambda r: False,      # pure Python, no deps
        "skip_reason": None,
    },
    {
        "name": "scoring",
        "fn": run_scoring_phase,
        "can_skip": lambda r: False,      # pure Python, no deps
        "skip_reason": None,
    },
    {
        "name": "ai",
        "fn": run_ai_phase,
        "can_skip": lambda r: not r.available("ai.llm"),
        "skip_reason": "no LLM API key configured — set ANTHROPIC_API_KEY or GEMINI_API_KEY",
    },
]


async def run_scan(scan_run_id: int) -> None:
    """
    Main orchestration entry point. Called by ARQ worker.

    Resilience guarantees:
    - Each phase is independent — failure in one doesn't cascade
    - Completed phases are checkpointed — job restart resumes from last checkpoint
    - Optional phases are skipped cleanly if dependencies unavailable
    - Phase failure → marked failed, scan continues to next phase
    - Final status: complete | partial_success | failed
      complete:        all required phases succeeded
      partial_success: some phases failed but scan produced usable data
      failed:          subdomain phase failed (no data produced)
    """
    log.info("scan_started", scan_run_id=scan_run_id)
    start_time = time.monotonic()

    async with async_session() as session:
        scan_run = await session.get(ScanRun, scan_run_id)
        target   = await session.get(Target, scan_run.target_id)

    root_domains = target.root_domains  # list[str]
    artifacts_base = f"{settings.artifacts_path}/{target.id}/{scan_run_id}"
    phase_errors: list[str] = []
    phase_skips: list[str] = []
    subdomain_phase_succeeded = False

    for phase_def in PHASES:
        phase_name = phase_def["name"]
        phase_row  = await get_phase(scan_run_id, phase_name)

        # ── Already complete (checkpoint resume) ──────────────────────
        if phase_row.status == "complete":
            log.info("phase_skipped_checkpoint", phase=phase_name, scan_run_id=scan_run_id)
            continue

        # ── Skip if dependency unavailable ────────────────────────────
        if phase_def["can_skip"](registry):
            reason = phase_def["skip_reason"] or "dependency unavailable"
            log.info("phase_skipped_capability",
                phase=phase_name,
                reason=reason,
                scan_run_id=scan_run_id,
            )
            await mark_phase_skipped(phase_row, reason)
            phase_skips.append(phase_name)
            continue

        # ── Run phase ─────────────────────────────────────────────────
        await mark_phase_running(phase_row)
        phase_start = time.monotonic()

        try:
            result = await phase_def["fn"](
                target_id=target.id,
                scan_run_id=scan_run_id,
                root_domains=root_domains,
                artifacts_dir=artifacts_base,
            )
            elapsed = time.monotonic() - phase_start
            await mark_phase_complete(phase_row, result, elapsed)

            if phase_name == "subdomain":
                subdomain_phase_succeeded = True

            log.info("phase_complete",
                phase=phase_name,
                duration_s=round(elapsed, 1),
                result_summary=result,
                scan_run_id=scan_run_id,
            )

        except Exception as e:
            elapsed = time.monotonic() - phase_start
            error_msg = f"{type(e).__name__}: {e}"
            log.error("phase_failed",
                phase=phase_name,
                error=error_msg,
                duration_s=round(elapsed, 1),
                scan_run_id=scan_run_id,
                exc_info=True,
            )
            await mark_phase_failed(phase_row, error_msg)
            phase_errors.append(f"{phase_name}: {error_msg}")

            # Subdomain phase failure → nothing else useful to run
            if phase_name == "subdomain":
                log.error("subdomain_phase_failed_aborting",
                    scan_run_id=scan_run_id,
                    message="Subdomain discovery failed. Aborting scan.",
                )
                await _finalize_scan(scan_run_id, "failed", phase_errors, phase_skips, start_time)
                return

            # All other phase failures → continue to next phase
            continue

    # ── Determine final status ─────────────────────────────────────────
    if not phase_errors:
        final_status = "complete"
    elif subdomain_phase_succeeded:
        final_status = "partial_success"
    else:
        final_status = "failed"

    await _finalize_scan(scan_run_id, final_status, phase_errors, phase_skips, start_time)


async def _finalize_scan(
    scan_run_id: int,
    status: str,
    errors: list[str],
    skips: list[str],
    start_time: float,
) -> None:
    elapsed = time.monotonic() - start_time
    log.info("scan_finalized",
        scan_run_id=scan_run_id,
        status=status,
        duration_s=round(elapsed, 1),
        phase_errors=errors,
        phase_skips=skips,
    )

    async with async_session() as session:
        scan_run = await session.get(ScanRun, scan_run_id)
        scan_run.status       = status
        scan_run.completed_at = datetime.utcnow()
        scan_run.error_message = "; ".join(errors) if errors else None
        await session.commit()

    summary_msg = (
        f"Scan {status}. "
        + (f"{len(errors)} phase(s) had errors. " if errors else "")
        + (f"{len(skips)} phase(s) skipped." if skips else "")
    )
    await scan_done(scan_run_id, summary_msg)
```

---

## SCAN PHASE STATUS VALUES

```python
# db/models.py — ScanPhase.status values

PHASE_STATUSES = {
    "pending":        "Not yet started",
    "running":        "Currently executing",
    "complete":       "Finished successfully",
    "failed":         "Raised an exception — scan continues to next phase",
    "skipped":        "Intentionally not run — capability unavailable",
    "partial_success":"Ran but produced incomplete results (e.g. some sources failed)",
}

# ScanRun.status values
SCAN_STATUSES = {
    "queued":          "Waiting in ARQ queue",
    "running":         "At least one phase currently executing",
    "complete":        "All required phases succeeded",
    "partial_success": "Subdomain phase succeeded but one or more later phases failed",
    "failed":          "Subdomain phase failed — no usable data produced",
}
```

---

## AI PHASE — GRACEFUL DEGRADATION

```python
# recon/phases/ai.py

import asyncio
import json
import structlog
from recon.capabilities import registry

log = structlog.get_logger()


async def run_ai_phase(
    target_id: int,
    scan_run_id: int,
    root_domains: list[str],
    artifacts_dir: str,
) -> dict:
    """
    AI enrichment. Entirely optional.
    Every sub-task (batch scoring, individual explanation, summary)
    is independent — failure in one never stops the others.
    """
    if not registry.available("ai.llm"):
        log.info("ai_phase_skipped",
            reason="no LLM API key",
            scan_run_id=scan_run_id,
        )
        return {"skipped": True, "reason": "no LLM configured"}

    results = {
        "findings_scored": 0,
        "findings_explained": 0,
        "summary_generated": False,
        "errors": [],
    }

    # ── Step 1: Score findings ─────────────────────────────────────────
    try:
        scored = await _score_findings(scan_run_id, target_id)
        results["findings_scored"] = scored
    except Exception as e:
        error = f"finding scoring failed: {e}"
        results["errors"].append(error)
        log.warning("ai_scoring_failed", error=error, scan_run_id=scan_run_id)
        # Continue — explanations and summary still valuable

    # ── Step 2: Explain takeover candidates ───────────────────────────
    try:
        explained = await _explain_takeovers(scan_run_id)
        results["findings_explained"] = explained
    except Exception as e:
        error = f"takeover explanation failed: {e}"
        results["errors"].append(error)
        log.warning("ai_explain_failed", error=error, scan_run_id=scan_run_id)

    # ── Step 3: Scan summary ───────────────────────────────────────────
    try:
        await _generate_summary(scan_run_id, target_id)
        results["summary_generated"] = True
    except Exception as e:
        error = f"summary generation failed: {e}"
        results["errors"].append(error)
        log.warning("ai_summary_failed", error=error, scan_run_id=scan_run_id)
        # Write fallback summary
        await _write_fallback_summary(scan_run_id)

    return results


async def _score_findings(scan_run_id: int, target_id: int) -> int:
    """Score findings in batches. One bad batch doesn't stop the rest."""
    from db.session import async_session
    from db.models import Finding
    from sqlalchemy import select
    from intelligence.ai import prioritize_findings_batch

    async with async_session() as session:
        rows = (await session.execute(
            select(Finding)
            .where(Finding.scan_run_id == scan_run_id)
            .order_by(Finding.id)
            .limit(300)  # hard cap — cost control
        )).scalars().all()

    if not rows:
        return 0

    chunks = [rows[i:i+30] for i in range(0, len(rows), 30)]
    total_scored = 0

    for chunk in chunks:
        try:
            scores = await prioritize_findings_batch(chunk)
            await _write_scores(scores)
            total_scored += len(scores)
        except Exception as e:
            log.warning("ai_batch_score_failed",
                chunk_size=len(chunk),
                error=str(e),
                scan_run_id=scan_run_id,
            )
            # Continue with next batch

    return total_scored


async def _write_fallback_summary(scan_run_id: int) -> None:
    """Write a minimal non-AI summary so UI always has something to show."""
    from db.session import async_session
    from db.models import ScanRun, Finding
    from sqlalchemy import select, func

    async with async_session() as session:
        scan_run = await session.get(ScanRun, scan_run_id)
        finding_count = (await session.execute(
            select(func.count()).where(Finding.scan_run_id == scan_run_id)
        )).scalar()

        scan_run.ai_summary = (
            f"Scan complete. "
            f"{scan_run.subdomains_found or 0} subdomains discovered. "
            f"{finding_count} findings. "
            f"AI summary unavailable — check LLM configuration."
        )
        await session.commit()
```

---

## HEALTH ENDPOINT

Exposes capability status at `/api/v1/health` so you can see exactly
what is and isn't working without reading logs.

```python
# backend/api/health.py

from fastapi import APIRouter
from recon.capabilities import registry

router = APIRouter()


@router.get("/api/v1/health")
async def health():
    """
    Returns current capability status.
    Use this to verify which sources and features are active.
    
    Example response:
    {
      "status": "healthy",
      "capabilities": {
        "binary.subfinder":    {"available": true,  "reason": "found at /root/go/bin/subfinder"},
        "binary.dnsx":         {"available": true,  "reason": "found at /root/go/bin/dnsx"},
        "binary.httpx":        {"available": true,  "reason": "found at /root/go/bin/httpx"},
        "source.crtsh":        {"available": true,  "reason": "reachable (HTTP 200)"},
        "source.wayback":      {"available": true,  "reason": "reachable (HTTP 200)"},
        "source.github":       {"available": true,  "reason": "GITHUB_TOKEN configured"},
        "source.chaos":        {"available": false, "reason": "CHAOS_API_KEY not set — source disabled"},
        "source.virustotal":   {"available": false, "reason": "VIRUSTOTAL_API_KEY not set — source disabled"},
        "ai.llm":              {"available": true,  "reason": "API key configured"},
        "storage.artifacts":   {"available": true,  "reason": "writable at /app/artifacts"}
      },
      "active_sources": ["crtsh", "wayback", "github", "subfinder", "assetfinder"],
      "missing_optional": ["chaos", "virustotal", "securitytrails", "censys"]
    }
    """
    caps = registry.summary()
    active_sources = [
        name.replace("source.", "")
        for name, info in caps.items()
        if name.startswith("source.") and info["available"]
    ]
    missing_optional = [
        name.replace("source.", "")
        for name, info in caps.items()
        if name.startswith("source.") and not info["available"]
    ]

    # System is "healthy" if at least one subdomain source works
    has_minimum = bool(active_sources)

    return {
        "status": "healthy" if has_minimum else "degraded",
        "capabilities": caps,
        "active_sources": active_sources,
        "missing_optional": missing_optional,
    }
```

---

## CHECKPOINT FUNCTIONS

```python
# recon/checkpoint.py

from datetime import datetime
import structlog
from db.session import async_session
from db.models import ScanPhase

log = structlog.get_logger()


async def get_phase(scan_run_id: int, phase_name: str) -> ScanPhase:
    async with async_session() as session:
        from sqlalchemy import select
        row = (await session.execute(
            select(ScanPhase)
            .where(ScanPhase.scan_run_id == scan_run_id)
            .where(ScanPhase.phase_name == phase_name)
        )).scalar_one_or_none()
        if not row:
            # Create it (should exist from scan creation, but be safe)
            row = ScanPhase(scan_run_id=scan_run_id, phase_name=phase_name, status="pending")
            session.add(row)
            await session.commit()
            await session.refresh(row)
        return row


async def mark_phase_running(phase: ScanPhase) -> None:
    async with async_session() as session:
        p = await session.get(ScanPhase, phase.id)
        p.status     = "running"
        p.started_at = datetime.utcnow()
        await session.commit()


async def mark_phase_complete(phase: ScanPhase, result: dict, duration_s: float) -> None:
    async with async_session() as session:
        p = await session.get(ScanPhase, phase.id)
        p.status           = "complete"
        p.completed_at     = datetime.utcnow()
        p.result_summary   = result
        await session.commit()


async def mark_phase_failed(phase: ScanPhase, error: str) -> None:
    async with async_session() as session:
        p = await session.get(ScanPhase, phase.id)
        p.status        = "failed"
        p.completed_at  = datetime.utcnow()
        p.error_message = error
        await session.commit()


async def mark_phase_skipped(phase: ScanPhase, reason: str) -> None:
    async with async_session() as session:
        p = await session.get(ScanPhase, phase.id)
        p.status        = "skipped"
        p.completed_at  = datetime.utcnow()
        p.error_message = reason
        await session.commit()
```

---

## WORKER STARTUP SEQUENCE

```python
# backend/worker.py — ARQ worker entrypoint

import asyncio
import structlog
from arq import cron
from arq.connections import RedisSettings

from config import settings
from recon.capabilities import build_registry
from recon.orchestrator import run_scan

log = structlog.get_logger()


async def startup(ctx):
    """
    Called once when ARQ worker starts.
    Builds capability registry — checks all binaries, API keys, network sources.
    Logs what is and isn't available.
    Never fails startup due to missing optional capabilities.
    """
    log.info("worker_starting")
    from recon import capabilities
    capabilities.registry = await build_registry()

    active_sources = capabilities.registry.available_sources()
    has_llm        = capabilities.registry.available("ai.llm")

    log.info("worker_ready",
        active_sources=active_sources,
        source_count=len(active_sources),
        ai_available=has_llm,
    )

    if not active_sources:
        log.warning("worker_no_sources",
            message="No subdomain sources available. Scans will produce empty results. "
                    "At minimum, crtsh and wayback should be reachable.",
        )


async def shutdown(ctx):
    log.info("worker_stopping")


class WorkerSettings:
    functions   = [run_scan]
    on_startup  = startup
    on_shutdown = shutdown
    redis_settings = RedisSettings.from_dsn(settings.redis_url)
    job_timeout    = settings.worker_job_timeout   # 86400 = 24h
    max_jobs       = settings.max_concurrent_scans # 3
    health_check_interval = 30
    retry_jobs     = True
    max_tries      = 3
```

---

## LOGGING CONVENTIONS FOR RESILIENCE EVENTS

Use these exact log keys so they are queryable in any log aggregator.

```python
# Source disabled (not an error — expected when key not configured)
log.info("optional_capability_unavailable", name="source.chaos", reason="CHAOS_API_KEY not set")

# Source ran but failed (warning — something that should have worked didn't)
log.warning("source_failed",   source="github",  error="...", scan_run_id=...)
log.warning("source_timeout",  source="wayback", timeout_s=60, scan_run_id=...)

# Phase skipped intentionally
log.info("phase_skipped_capability", phase="ai", reason="no LLM API key", scan_run_id=...)
log.info("phase_skipped_checkpoint", phase="dns",                          scan_run_id=...)

# Phase failed but scan continues
log.error("phase_failed", phase="http", error="...", scan_run_id=...)

# Parse errors (debug level — not actionable unless count is very high)
log.debug("jsonl_parse_error",    tool="httpx", line_num=42, error="...")
log.debug("finding_normalize_error", tool="dnsx", line_num=7, error="...")

# AI sub-task failures (warning — AI is optional, scan still has value)
log.warning("ai_scoring_failed",  error="...", scan_run_id=...)
log.warning("ai_summary_failed",  error="...", scan_run_id=...)

# Artifact write failures (warning — debugging harder but scan continues)
log.warning("artifact_write_failed", path="...", error="...", scan_run_id=...)

# Scan finalized
log.info("scan_finalized",
    scan_run_id=...,
    status="partial_success",   # complete | partial_success | failed
    duration_s=3612,
    phase_errors=["http: httpx binary not found"],
    phase_skips=["ai"],
)
```

---

## FRONTEND — DISPLAYING DEGRADED STATE

The UI should communicate partial success clearly, not hide it.

```
Scan run status display:
  ✅ complete         "Scan complete — all phases succeeded"
  ⚠️  partial_success "Scan complete with warnings — some phases had issues"
  ❌ failed           "Scan failed — subdomain discovery could not run"
  🔄 running          "Scanning — {current_phase} phase"

Phase breakdown display (always shown in scan detail):
  ✅ complete        
  ⚠️  partial_success 
  ⏭  skipped         shown with reason: "AI phase skipped — no LLM configured"
  ❌ failed           shown with error message
  ⏸  pending         

Health page (/health):
  Shows capability registry summary.
  "3 of 9 sources active"
  Lists missing keys with instructions on where to get them.
  This page is the first thing to check when a scan produces fewer results than expected.
```

---

## WHAT MUST NEVER CRASH THE SCAN

```
✅ Missing any optional API key → source skipped, logged at info
✅ Missing binary (subfinder, httpx) → phase continues without it
✅ crt.sh unreachable → wayback + others still run
✅ Wayback Machine timeout → other sources continue
✅ GitHub rate limited → github source logs warning, returns []
✅ dnsx binary exits non-zero → logs error, phase marked partial_success
✅ One bad JSONL line from any tool → line skipped, rest parsed
✅ Takeover HTTP check fails → that asset logged, others continue
✅ AI API returns 429 (rate limit) → batch retried 3x, then skipped
✅ AI returns malformed JSON → batch logged, scores set to null
✅ Artifact directory not writable → scan continues without saving files
✅ Redis publish fails (progress event) → logged as warning, scan continues
✅ Summary generation fails → fallback summary written, scan still complete

❌ Postgres connection fails → scan cannot run (required dependency)
❌ No subdomain sources return anything → scan marked failed (no data)
```
