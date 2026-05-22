import asyncio
import os
from pathlib import Path

import structlog
import yaml

log = structlog.get_logger()

PROVIDER_CONFIG_PATH = Path.home() / ".config" / "subfinder" / "provider-config.yaml"


def write_provider_config() -> int:
    providers = {}
    key_map = {
        "virustotal": ("VIRUSTOTAL_API_KEY", lambda key: [key]),
        "securitytrails": ("SECURITYTRAILS_API_KEY", lambda key: [key]),
        "urlscan": ("URLSCAN_API_KEY", lambda key: [key]),
        "github": ("GITHUB_TOKEN", lambda key: [key]),
        "shodan": ("SHODAN_KEY", lambda key: [key]),
        "chaos": ("CHAOS_API_KEY", lambda key: [key]),
    }
    for provider, (env_key, formatter) in key_map.items():
        value = os.environ.get(env_key, "").strip()
        if value:
            providers[provider] = formatter(value)

    censys_id = os.environ.get("CENSYS_API_ID", "").strip()
    censys_secret = os.environ.get("CENSYS_API_SECRET", "").strip()
    if censys_id and censys_secret:
        providers["censys"] = [f"{censys_id}:{censys_secret}"]

    if not providers:
        log.info("subfinder_no_api_keys")
        return 0

    try:
        PROVIDER_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with open(PROVIDER_CONFIG_PATH, "w", encoding="utf-8") as handle:
            yaml.dump(providers, handle, default_flow_style=False)
        log.info("subfinder_provider_config_written", providers=list(providers))
        return len(providers)
    except Exception as exc:
        log.warning("subfinder_provider_config_failed", error=str(exc))
        return 0


async def run_subfinder(domain: str, artifacts_dir: str) -> list[str]:
    os.makedirs(artifacts_dir, exist_ok=True)
    output_file = os.path.join(artifacts_dir, "subfinder.txt")
    proc = await asyncio.create_subprocess_exec(
        "subfinder",
        "-d",
        domain,
        "-all",
        "-silent",
        "-o",
        output_file,
        "-timeout",
        "30",
        "-t",
        "10",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=300)
    if stderr:
        err = stderr.decode(errors="ignore").strip()
        if err and "WARN" not in err and "INFO" not in err:
            log.debug("subfinder_stderr", domain=domain, stderr=err[:300])
    try:
        with open(output_file, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except FileNotFoundError:
        lines = stdout.decode(errors="ignore").splitlines()
    return [line.strip() for line in lines if line.strip()]
