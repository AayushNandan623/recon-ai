from __future__ import annotations

import asyncio
import os
from pathlib import Path

import structlog

from recon.normalizer import extract_candidate_values, parse_jsonl_lines

log = structlog.get_logger()

PROVIDER_CONFIG_PATH = Path.home() / ".config" / "subfinder" / "provider-config.yaml"


def _artifact_file(artifacts_dir: str, domain: str) -> Path:
    safe_domain = domain.replace("*", "").replace("/", "_").replace(":", "_")
    return Path(artifacts_dir) / f"subfinder_{safe_domain}.jsonl"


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


def write_provider_config() -> int:
    """
    Write subfinder provider config from environment variables.

    Kept dependency-free for the current backend image: the structure here is a
    simple provider -> list-of-token YAML document.
    """
    providers: dict[str, list[str]] = {}
    env_map = {
        "virustotal": "VIRUSTOTAL_API_KEY",
        "securitytrails": "SECURITYTRAILS_API_KEY",
        "urlscan": "URLSCAN_API_KEY",
        "github": "GITHUB_TOKEN",
        "shodan": "SHODAN_KEY",
        "chaos": "CHAOS_API_KEY",
    }
    for provider, env_name in env_map.items():
        value = os.environ.get(env_name, "").strip()
        if value:
            providers[provider] = [value]

    censys_id = os.environ.get("CENSYS_API_ID", "").strip()
    censys_secret = os.environ.get("CENSYS_API_SECRET", "").strip()
    if censys_id and censys_secret:
        providers["censys"] = [f"{censys_id}:{censys_secret}"]

    if not providers:
        log.info("subfinder_no_api_keys")
        return 0

    lines = ["# Generated from environment variables"]
    for provider, values in sorted(providers.items()):
        lines.append(f"{provider}:")
        lines.extend(f"  - {value}" for value in values)

    try:
        PROVIDER_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        PROVIDER_CONFIG_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    except Exception as exc:
        log.warning(
            "subfinder_provider_config_failed",
            path=str(PROVIDER_CONFIG_PATH),
            error=str(exc),
            error_type=type(exc).__name__,
        )
        return 0

    log.info(
        "subfinder_provider_config_written",
        path=str(PROVIDER_CONFIG_PATH),
        providers=sorted(providers),
    )
    return len(providers)


async def run_subfinder(domain: str, artifacts_dir: str) -> list[str]:
    """
    Run subfinder with JSONL output and return raw hostname candidates.

    The caller owns timeout isolation. This executor still preserves stdout as a
    raw artifact and returns partial parse results even when subfinder exits
    non-zero after producing data.
    """
    output_file = _artifact_file(artifacts_dir, domain)
    cmd = [
        "subfinder",
        "-d",
        domain,
        "-all",
        "-silent",
        "-json",
        "-o",
        str(output_file),
        "-timeout",
        "30",
        "-t",
        "10",
    ]

    log.info("subfinder_started", domain=domain)
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await proc.communicate()

    raw = ""
    try:
        raw = output_file.read_text(encoding="utf-8")
    except FileNotFoundError:
        raw = stdout.decode(errors="replace")
        _write_artifact(output_file, raw)
    except Exception as exc:
        log.warning("artifact_read_failed", path=str(output_file), error=str(exc))
        raw = stdout.decode(errors="replace")

    if stderr:
        log.debug(
            "subfinder_stderr",
            domain=domain,
            returncode=proc.returncode,
            stderr=stderr.decode(errors="replace")[:1000],
        )

    if proc.returncode not in (0, None):
        log.warning("subfinder_nonzero_exit", domain=domain, returncode=proc.returncode)

    subdomains: list[str] = []
    for record in parse_jsonl_lines(raw, source="subfinder"):
        subdomains.extend(extract_candidate_values(record))

    if not subdomains:
        subdomains = [
            line.strip()
            for line in raw.splitlines()
            if line.strip() and not line.startswith("{")
        ]

    return subdomains
