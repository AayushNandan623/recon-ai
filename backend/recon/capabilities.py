import importlib.util
import os
import shutil
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import structlog

from config import Settings, settings

log = structlog.get_logger()


@dataclass(frozen=True, slots=True)
class Capability:
    name: str
    available: bool
    reason: str
    optional: bool = True
    detail: dict[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class CapabilityRegistry:
    def __init__(self) -> None:
        self._capabilities: dict[str, Capability] = {}

    def register(self, capability: Capability) -> None:
        self._capabilities[capability.name] = capability

    def available(self, name: str) -> bool:
        capability = self._capabilities.get(name)
        return bool(capability and capability.available)

    def get(self, name: str) -> Capability | None:
        return self._capabilities.get(name)

    def all(self) -> list[Capability]:
        return list(self._capabilities.values())

    def required_missing(self) -> list[Capability]:
        return [
            capability
            for capability in self._capabilities.values()
            if not capability.optional and not capability.available
        ]

    def summary(self) -> dict[str, dict[str, Any]]:
        return {name: capability.as_dict() for name, capability in self._capabilities.items()}


registry = CapabilityRegistry()


def _check_python_package(import_name: str, capability_name: str) -> Capability:
    found = importlib.util.find_spec(import_name) is not None
    return Capability(
        name=capability_name,
        available=found,
        reason=f"{import_name} importable" if found else f"{import_name} not installed",
        optional=False,
    )


def _check_binary(binary_name: str) -> Capability:
    path = shutil.which(binary_name)
    return Capability(
        name=f"binary.{binary_name}",
        available=path is not None,
        reason=f"found at {path}" if path else f"{binary_name} not found",
        optional=True,
    )


def _check_api_key(name: str, value: str, capability_name: str) -> Capability:
    configured = bool(value.strip())
    return Capability(
        name=capability_name,
        available=configured,
        reason=f"{name} configured" if configured else f"{name} not set",
        optional=True,
    )


def _check_artifact_storage(path: Path) -> Capability:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".capability_write_test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return Capability(
            name="storage.artifacts",
            available=True,
            reason=f"writable at {path}",
            optional=True,
        )
    except Exception as exc:
        return Capability(
            name="storage.artifacts",
            available=False,
            reason=f"{type(exc).__name__}: {exc}",
            optional=True,
        )


def build_registry(config: Settings = settings) -> CapabilityRegistry:
    fresh = CapabilityRegistry()
    fresh.register(_check_python_package("fastapi", "package.fastapi"))
    fresh.register(_check_python_package("sqlalchemy", "package.sqlalchemy"))
    fresh.register(_check_python_package("asyncpg", "package.asyncpg"))
    fresh.register(_check_python_package("pydantic_settings", "package.pydantic_settings"))
    fresh.register(_check_python_package("structlog", "package.structlog"))
    fresh.register(
        Capability(
            name="config.database_url",
            available=bool(config.database_url.strip()),
            reason="DATABASE_URL configured"
            if config.database_url.strip()
            else "DATABASE_URL missing",
            optional=False,
        )
    )
    fresh.register(
        Capability(
            name="config.redis_url",
            available=bool(config.redis_url.strip()),
            reason="REDIS_URL configured" if config.redis_url.strip() else "REDIS_URL missing",
            optional=True,
        )
    )
    fresh.register(_check_artifact_storage(config.artifacts_path))

    for binary in ("subfinder", "dnsx", "httpx", "assetfinder"):
        fresh.register(_check_binary(binary))

    fresh.register(_check_api_key("GITHUB_TOKEN", config.github_token, "source.github"))
    fresh.register(_check_api_key("CHAOS_API_KEY", config.chaos_api_key, "source.chaos"))
    fresh.register(
        _check_api_key("VIRUSTOTAL_API_KEY", config.virustotal_api_key, "source.virustotal")
    )
    fresh.register(
        _check_api_key(
            "SECURITYTRAILS_API_KEY",
            config.securitytrails_api_key,
            "source.securitytrails",
        )
    )
    fresh.register(_check_api_key("CENSYS_API_ID", config.censys_api_id, "source.censys"))
    fresh.register(_check_api_key("URLSCAN_API_KEY", config.urlscan_api_key, "source.urlscan"))
    fresh.register(_check_api_key("SHODAN_KEY", config.shodan_key, "source.shodan"))
    fresh.register(
        Capability(
            name="ai.llm",
            available=bool(config.anthropic_api_key or config.gemini_api_key),
            reason="LLM API key configured"
            if config.anthropic_api_key or config.gemini_api_key
            else "no LLM API key configured",
            optional=True,
        )
    )

    registry._capabilities = dict(fresh._capabilities)
    missing = registry.required_missing()
    log.info(
        "capability_registry_built",
        total=len(registry.all()),
        unavailable=sum(not capability.available for capability in registry.all()),
        required_missing=[capability.name for capability in missing],
    )
    return registry


def env_flag(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.lower() in {"1", "true", "yes", "on"}
