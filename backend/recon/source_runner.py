from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import structlog

log = structlog.get_logger()

SourceFn = Callable[[str, str], Awaitable[list[str]]]

SOURCE_TIMEOUTS: dict[str, int] = {
    "subfinder": 300,
    "assetfinder": 60,
    "crtsh": 30,
}
DEFAULT_TIMEOUT = 60


@dataclass(frozen=True)
class SourceResult:
    source: str
    domain: str
    subdomains: list[str]
    ok: bool
    timed_out: bool = False
    error: str | None = None
    duration_s: float = 0.0


async def run_source_safely(
    source_name: str,
    source_fn: SourceFn,
    domain: str,
    artifacts_dir: str,
    scan_run_id: int,
) -> SourceResult:
    """
    Run one source with fault isolation.

    This function never raises to the caller: timeouts, subprocess failures,
    parsing errors, and artifact-write exceptions degrade to an empty result for
    that source while sibling sources keep running.
    """
    timeout = SOURCE_TIMEOUTS.get(source_name, DEFAULT_TIMEOUT)
    start = time.monotonic()

    try:
        subdomains = await asyncio.wait_for(
            source_fn(domain, artifacts_dir),
            timeout=timeout,
        )
    except asyncio.TimeoutError:
        duration_s = round(time.monotonic() - start, 3)
        log.warning(
            "source_timeout",
            source=source_name,
            domain=domain,
            timeout_s=timeout,
            duration_s=duration_s,
            scan_run_id=scan_run_id,
        )
        return SourceResult(
            source=source_name,
            domain=domain,
            subdomains=[],
            ok=False,
            timed_out=True,
            error=f"timed out after {timeout}s",
            duration_s=duration_s,
        )
    except Exception as exc:
        duration_s = round(time.monotonic() - start, 3)
        log.warning(
            "source_failed",
            source=source_name,
            domain=domain,
            error=str(exc),
            error_type=type(exc).__name__,
            duration_s=duration_s,
            scan_run_id=scan_run_id,
        )
        return SourceResult(
            source=source_name,
            domain=domain,
            subdomains=[],
            ok=False,
            error=str(exc),
            duration_s=duration_s,
        )

    duration_s = round(time.monotonic() - start, 3)
    log.info(
        "source_complete",
        source=source_name,
        domain=domain,
        count=len(subdomains),
        duration_s=duration_s,
        scan_run_id=scan_run_id,
    )
    return SourceResult(
        source=source_name,
        domain=domain,
        subdomains=subdomains,
        ok=True,
        duration_s=duration_s,
    )
