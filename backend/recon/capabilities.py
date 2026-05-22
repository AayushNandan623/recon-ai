import asyncio
import os
import shutil
from dataclasses import dataclass

import httpx
import structlog

from config import settings

log = structlog.get_logger()


@dataclass
class Capability:
    name: str
    available: bool
    reason: str
    optional: bool


class CapabilityRegistry:
    def __init__(self) -> None:
        self._caps: dict[str, Capability] = {}

    def register(self, cap: Capability) -> None:
        self._caps[cap.name] = cap

    def available(self, name: str) -> bool:
        cap = self._caps.get(name)
        return bool(cap and cap.available)

    def summary(self) -> dict[str, dict[str, object]]:
        return {
            cap.name: {"available": cap.available, "reason": cap.reason}
            for cap in self._caps.values()
        }

    def all(self) -> list[Capability]:
        return list(self._caps.values())

    def available_sources(self) -> list[str]:
        return [
            name
            for name, cap in self._caps.items()
            if name.startswith("source.") and cap.available
        ]


registry = CapabilityRegistry()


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
        reason=f"{key_name} configured" if available else f"{key_name} not set",
        optional=True,
    )


async def _check_http_reachable(url: str, name: str) -> Capability:
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            response = await client.get(url)
        ok = response.status_code < 500
        return Capability(
            name=f"source.{name}",
            available=ok,
            reason=f"reachable HTTP {response.status_code}"
            if ok
            else f"returned HTTP {response.status_code}",
            optional=True,
        )
    except Exception as exc:
        return Capability(
            name=f"source.{name}",
            available=False,
            reason=f"unreachable: {type(exc).__name__}",
            optional=True,
        )


def _check_artifact_storage() -> Capability:
    try:
        os.makedirs(settings.artifacts_path, exist_ok=True)
        test_file = os.path.join(settings.artifacts_path, ".write_test")
        with open(test_file, "w", encoding="utf-8") as handle:
            handle.write("ok")
        os.remove(test_file)
        return Capability("storage.artifacts", True, f"writable at {settings.artifacts_path}", True)
    except Exception as exc:
        return Capability("storage.artifacts", False, f"not writable: {exc}", True)


async def build_registry() -> CapabilityRegistry:
    for binary in ["subfinder", "dnsx", "httpx", "assetfinder"]:
        registry.register(_check_binary(binary))

    registry.register(_check_api_key("GITHUB_TOKEN", settings.github_token, "github"))
    registry.register(_check_api_key("CHAOS_API_KEY", settings.chaos_api_key, "chaos"))
    registry.register(
        _check_api_key("VIRUSTOTAL_API_KEY", settings.virustotal_api_key, "virustotal")
    )
    registry.register(
        _check_api_key(
            "SECURITYTRAILS_API_KEY",
            settings.securitytrails_api_key,
            "securitytrails",
        )
    )
    registry.register(_check_api_key("CENSYS_API_ID", settings.censys_api_id, "censys"))
    registry.register(_check_api_key("URLSCAN_API_KEY", settings.urlscan_api_key, "urlscan"))
    registry.register(_check_api_key("SHODAN_KEY", settings.shodan_key, "shodan"))
    registry.register(
        Capability(
            "ai.llm",
            bool(settings.anthropic_api_key or settings.gemini_api_key),
            "API key configured"
            if settings.anthropic_api_key or settings.gemini_api_key
            else "no ANTHROPIC_API_KEY or GEMINI_API_KEY",
            True,
        )
    )
    registry.register(_check_artifact_storage())

    checks = await asyncio.gather(
        _check_http_reachable("https://crt.sh/?q=%.example.com&output=json", "crtsh"),
        _check_http_reachable(
            "http://web.archive.org/cdx/search/cdx?url=example.com&limit=1",
            "wayback",
        ),
        return_exceptions=True,
    )
    for check in checks:
        if isinstance(check, Capability):
            registry.register(check)

    log.info(
        "capability_check_complete",
        available=sum(1 for cap in registry.all() if cap.available),
        total=len(registry.all()),
        sources=registry.available_sources(),
    )
    return registry
