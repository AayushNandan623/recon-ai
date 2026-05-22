from __future__ import annotations

import asyncio
from pathlib import Path

import structlog

log = structlog.get_logger()


def _artifact_file(artifacts_dir: str, domain: str) -> Path:
    safe_domain = domain.replace("*", "").replace("/", "_").replace(":", "_")
    return Path(artifacts_dir) / f"assetfinder_{safe_domain}.txt"


def _write_artifact(path: Path, content: str) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    except Exception as exc:
        log.warning(
            "artifact_write_failed",
            path=str(path),
            error=str(exc),
            error_type=type(exc).__name__,
        )


async def run_assetfinder(domain: str, artifacts_dir: str) -> list[str]:
    """Run assetfinder and save raw stdout as an artifact."""
    output_file = _artifact_file(artifacts_dir, domain)
    log.info("assetfinder_started", domain=domain)
    proc = await asyncio.create_subprocess_exec(
        "assetfinder",
        "--subs-only",
        domain,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await proc.communicate()
    raw = stdout.decode(errors="replace")
    _write_artifact(output_file, raw)

    if stderr:
        log.debug(
            "assetfinder_stderr",
            domain=domain,
            returncode=proc.returncode,
            stderr=stderr.decode(errors="replace")[:1000],
        )
    if proc.returncode not in (0, None):
        log.warning("assetfinder_nonzero_exit", domain=domain, returncode=proc.returncode)

    return [line.strip() for line in raw.splitlines() if line.strip()]
