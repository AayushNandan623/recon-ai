import asyncio
import time
from collections.abc import Awaitable, Callable

import structlog

log = structlog.get_logger()

SOURCE_TIMEOUTS = {
    "subfinder": 300,
    "assetfinder": 60,
    "crtsh": 30,
    "wayback": 60,
    "chaos": 30,
    "github": 120,
}
DEFAULT_TIMEOUT = 60


async def run_source_safely(
    source_name: str,
    source_fn: Callable[[str, str], Awaitable[list[str]]],
    domain: str,
    artifacts_dir: str,
    scan_run_id: int,
) -> tuple[str, list[str]]:
    timeout = SOURCE_TIMEOUTS.get(source_name, DEFAULT_TIMEOUT)
    started = time.monotonic()
    try:
        results = await asyncio.wait_for(source_fn(domain, artifacts_dir), timeout=timeout)
        log.info(
            "source_complete",
            source=source_name,
            domain=domain,
            count=len(results),
            duration_s=round(time.monotonic() - started, 1),
            scan_run_id=scan_run_id,
        )
        return source_name, results
    except asyncio.TimeoutError:
        log.warning(
            "source_timeout",
            source=source_name,
            domain=domain,
            timeout_s=timeout,
            scan_run_id=scan_run_id,
        )
        return source_name, []
    except Exception as exc:
        log.warning(
            "source_failed",
            source=source_name,
            domain=domain,
            error=str(exc),
            error_type=type(exc).__name__,
            scan_run_id=scan_run_id,
        )
        return source_name, []
