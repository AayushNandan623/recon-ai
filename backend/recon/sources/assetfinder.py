from __future__ import annotations

import asyncio
from pathlib import Path

import structlog

from recon.normalizer import deduplicate_subdomains

log = structlog.get_logger()

ASSETFINDER_TIMEOUT_S = 55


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
    """Run assetfinder and return normalized subdomain assets."""
    output_file = _artifact_file(artifacts_dir, domain)
    log.info("assetfinder_started", domain=domain)
    try:
        proc = await asyncio.create_subprocess_exec(
            "assetfinder",
            "--subs-only",
            domain,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError:
        log.warning("assetfinder_unavailable", domain=domain, binary="assetfinder")
        _write_artifact(output_file, "")
        return []
    except OSError as exc:
        log.warning(
            "assetfinder_launch_failed",
            domain=domain,
            error=str(exc),
            error_type=type(exc).__name__,
        )
        _write_artifact(output_file, "")
        return []

    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(),
            timeout=ASSETFINDER_TIMEOUT_S,
        )
        returncode = proc.returncode
    except asyncio.TimeoutError:
        proc.kill()
        stdout, stderr = await proc.communicate()
        returncode = proc.returncode
        log.warning(
            "assetfinder_timeout",
            domain=domain,
            timeout_s=ASSETFINDER_TIMEOUT_S,
            returncode=returncode,
        )
    except asyncio.CancelledError:
        proc.kill()
        stdout, stderr = await proc.communicate()
        _write_artifact(output_file, stdout.decode(errors="replace"))
        log.warning("assetfinder_cancelled", domain=domain, returncode=proc.returncode)
        raise

    raw = stdout.decode(errors="replace")
    _write_artifact(output_file, raw)

    if stderr:
        log.debug(
            "assetfinder_stderr",
            domain=domain,
            returncode=returncode,
            stderr=stderr.decode(errors="replace")[:1000],
        )
    if returncode not in (0, None):
        log.warning("assetfinder_nonzero_exit", domain=domain, returncode=returncode)

    candidates = [line.strip() for line in raw.splitlines() if line.strip()]
    subdomains = deduplicate_subdomains(candidates, [domain])
    log.info(
        "assetfinder_complete",
        domain=domain,
        candidates=len(candidates),
        normalized=len(subdomains),
        artifact=str(output_file),
        returncode=returncode,
    )
    return subdomains
