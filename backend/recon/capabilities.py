import importlib.util
import os
import shutil
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterable, Literal

import structlog

from config import Settings, settings
from db.session import check_database
from recon.fingerprints import DEFAULT_TAKEOVER_FINGERPRINT_PATHS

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


@dataclass(frozen=True, slots=True)
class DoctorCheck:
    name: str
    status: Literal["ok", "warn", "fail"]
    reason: str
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
        return {
            name: capability.as_dict()
            for name, capability in self._capabilities.items()
        }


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
    detail = {"path": str(path)}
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
            detail=detail,
        )
    except Exception as exc:
        return Capability(
            name="storage.artifacts",
            available=False,
            reason=f"{type(exc).__name__}: {exc}",
            optional=True,
            detail=detail,
        )


def _env_value(name: str, fallback: str = "") -> str:
    value = os.environ.get(name)
    if value is None:
        return fallback
    value = value.strip()
    return value or fallback


def _adc_path() -> Path:
    explicit = _env_value("GOOGLE_APPLICATION_CREDENTIALS")
    if explicit:
        return Path(explicit).expanduser()
    return Path.home() / ".config" / "gcloud" / "application_default_credentials.json"


def _check_source_static(source_name: str, reason: str) -> Capability:
    return Capability(
        name=f"source.{source_name}",
        available=True,
        reason=reason,
        optional=True,
    )


def _check_source_from_binary(
    source_name: str, binary_capability: Capability
) -> Capability:
    return Capability(
        name=f"source.{source_name}",
        available=binary_capability.available,
        reason=binary_capability.reason,
        optional=True,
        detail={"binary": binary_capability.name},
    )


def _check_gemini_key(config: Settings) -> Capability:
    gemini_key = _env_value("GEMINI_API_KEY", config.gemini_api_key)
    return _check_api_key("GEMINI_API_KEY", gemini_key, "ai.gemini")


def _check_claude_key(config: Settings) -> Capability:
    anthropic_key = _env_value("ANTHROPIC_API_KEY", config.anthropic_api_key)
    return _check_api_key("ANTHROPIC_API_KEY", anthropic_key, "ai.claude")


def _check_openai_compatible(config: Settings) -> Capability:
    configured = bool(
        _env_value("AI_API_KEY", config.ai_api_key)
        and _env_value("AI_API_BASE", config.ai_api_base)
        and _env_value("AI_MODEL_NAME", config.ai_model_name)
    )
    return Capability(
        name="ai.openai_compatible",
        available=configured,
        reason=(
            "OpenAI-compatible provider configured"
            if configured
            else "AI_API_KEY, AI_API_BASE, and AI_MODEL_NAME are required"
        ),
        optional=True,
    )


def _check_vertex_iam(config: Settings) -> Capability:
    use_vertex = env_flag("USE_VERTEX_IAM", False)
    project_id = _env_value("GCP_PROJECT_ID")
    adc_path = _adc_path()
    adc_present = adc_path.is_file()

    if not use_vertex:
        return Capability(
            name="ai.vertex_iam",
            available=False,
            reason="USE_VERTEX_IAM not enabled",
            optional=True,
            detail={
                "use_vertex_iam": False,
                "gcp_project_id_configured": bool(project_id),
                "adc_path": str(adc_path),
                "adc_present": adc_present,
            },
        )

    if not project_id:
        return Capability(
            name="ai.vertex_iam",
            available=False,
            reason="GCP_PROJECT_ID not set",
            optional=True,
            detail={
                "use_vertex_iam": True,
                "gcp_project_id_configured": False,
                "adc_path": str(adc_path),
                "adc_present": adc_present,
            },
        )

    reason = "Vertex IAM configured"
    if not adc_present:
        reason = "Vertex IAM enabled; credentials file not found"
    return Capability(
        name="ai.vertex_iam",
        available=True,
        reason=reason,
        optional=True,
        detail={
            "use_vertex_iam": True,
            "gcp_project_id_configured": True,
            "adc_path": str(adc_path),
            "adc_present": adc_present,
        },
    )


def _ai_config_snapshot(config: Settings) -> dict[str, Any]:
    gemini_key = _env_value("GEMINI_API_KEY", config.gemini_api_key)
    anthropic_key = _env_value("ANTHROPIC_API_KEY", config.anthropic_api_key)
    openai_key = _env_value("AI_API_KEY", config.ai_api_key)
    openai_base = _env_value("AI_API_BASE", config.ai_api_base)
    openai_model = _env_value("AI_MODEL_NAME", config.ai_model_name)
    use_vertex = env_flag("USE_VERTEX_IAM", False)
    project_id = _env_value("GCP_PROJECT_ID")
    location = _env_value("GCP_LOCATION", "us-central1") or "us-central1"
    adc_path = _adc_path()
    adc_present = adc_path.is_file()
    return {
        "gemini_api_key_configured": bool(gemini_key),
        "anthropic_api_key_configured": bool(anthropic_key),
        "openai_compatible_configured": bool(
            openai_key and openai_base and openai_model
        ),
        "use_vertex_iam": use_vertex,
        "gcp_project_id_configured": bool(project_id),
        "gcp_location": location,
        "adc_path": str(adc_path),
        "adc_present": adc_present,
        "google_application_credentials_set": bool(
            _env_value("GOOGLE_APPLICATION_CREDENTIALS")
        ),
    }


def build_registry(config: Settings = settings) -> CapabilityRegistry:
    fresh = CapabilityRegistry()
    fresh.register(_check_python_package("fastapi", "package.fastapi"))
    fresh.register(_check_python_package("sqlalchemy", "package.sqlalchemy"))
    fresh.register(_check_python_package("asyncpg", "package.asyncpg"))
    fresh.register(
        _check_python_package("pydantic_settings", "package.pydantic_settings")
    )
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
            reason="REDIS_URL configured"
            if config.redis_url.strip()
            else "REDIS_URL missing",
            optional=True,
        )
    )
    fresh.register(_check_artifact_storage(config.artifacts_path))

    binary_capabilities: dict[str, Capability] = {}
    for binary in ("subfinder", "dnsx", "httpx", "assetfinder"):
        capability = _check_binary(binary)
        binary_capabilities[binary] = capability
        fresh.register(capability)

    if "subfinder" in binary_capabilities:
        fresh.register(
            _check_source_from_binary("subfinder", binary_capabilities["subfinder"])
        )
    if "assetfinder" in binary_capabilities:
        fresh.register(
            _check_source_from_binary("assetfinder", binary_capabilities["assetfinder"])
        )
    fresh.register(_check_source_static("crtsh", "public CT source"))
    fresh.register(_check_source_static("wayback", "public archive source"))

    fresh.register(_check_api_key("GITHUB_TOKEN", config.github_token, "source.github"))
    fresh.register(
        _check_api_key("CHAOS_API_KEY", config.chaos_api_key, "source.chaos")
    )
    fresh.register(
        _check_api_key(
            "VIRUSTOTAL_API_KEY", config.virustotal_api_key, "source.virustotal"
        )
    )
    fresh.register(
        _check_api_key(
            "SECURITYTRAILS_API_KEY",
            config.securitytrails_api_key,
            "source.securitytrails",
        )
    )
    fresh.register(
        _check_api_key("CENSYS_API_ID", config.censys_api_id, "source.censys")
    )
    fresh.register(
        _check_api_key("URLSCAN_API_KEY", config.urlscan_api_key, "source.urlscan")
    )
    fresh.register(_check_api_key("SHODAN_KEY", config.shodan_key, "source.shodan"))
    gemini_capability = _check_gemini_key(config)
    claude_capability = _check_claude_key(config)
    vertex_capability = _check_vertex_iam(config)
    openai_capability = _check_openai_compatible(config)

    fresh.register(gemini_capability)
    fresh.register(claude_capability)
    fresh.register(vertex_capability)
    fresh.register(openai_capability)

    ai_providers = [
        name
        for name, capability in (
            ("gemini", gemini_capability),
            ("claude", claude_capability),
            ("vertex_iam", vertex_capability),
            ("openai_compatible", openai_capability),
        )
        if capability.available
    ]
    fresh.register(
        Capability(
            name="ai.llm",
            available=bool(ai_providers),
            reason="LLM provider configured"
            if ai_providers
            else "no LLM provider configured",
            optional=True,
            detail={"providers": ai_providers},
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


REQUIRED_BINARIES: tuple[str, ...] = ("subfinder", "assetfinder", "httpx")


def _status_for(available: bool, optional: bool) -> Literal["ok", "warn", "fail"]:
    if available:
        return "ok"
    return "warn" if optional else "fail"


def _summarize_checks(checks: Iterable[DoctorCheck]) -> dict[str, int]:
    summary = {"ok": 0, "warn": 0, "fail": 0}
    for check in checks:
        summary[check.status] = summary.get(check.status, 0) + 1
    return summary


def _human_lines(checks: Iterable[DoctorCheck]) -> list[str]:
    return [f"{check.status} | {check.name} | {check.reason}" for check in checks]


def _ensure_directory(path: Path) -> tuple[bool, str]:
    try:
        path.mkdir(parents=True, exist_ok=True)
        if path.exists():
            return True, f"present at {path}"
        return False, f"{path} missing"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


async def check_redis(redis_url: str) -> tuple[bool, str]:
    url = redis_url.strip()
    if not url:
        return False, "REDIS_URL not configured"
    try:
        import redis.asyncio as redis_async
    except Exception as exc:
        return False, f"redis client unavailable: {type(exc).__name__}"

    client = redis_async.from_url(url)
    try:
        await client.ping()
        return True, "redis reachable"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"
    finally:
        close = getattr(client, "aclose", None) or getattr(client, "close", None)
        if close is not None:
            result = close()
            if hasattr(result, "__await__"):
                await result


async def doctor_report(config: Settings = settings) -> dict[str, Any]:
    checks: list[DoctorCheck] = []
    created_at = datetime.now(UTC).isoformat()

    def add_check(
        name: str,
        available: bool,
        reason: str,
        *,
        optional: bool,
        detail: dict[str, Any] | None = None,
    ) -> None:
        checks.append(
            DoctorCheck(
                name=name,
                status=_status_for(available, optional),
                reason=reason,
                detail=detail,
            )
        )

    try:
        try:
            db_ok, db_reason = await check_database()
        except Exception as exc:
            db_ok = False
            db_reason = f"{type(exc).__name__}: {exc}"
        add_check("database", db_ok, db_reason, optional=False)

        redis_configured = bool(config.redis_url.strip())
        if redis_configured:
            try:
                redis_ok, redis_reason = await check_redis(config.redis_url)
            except Exception as exc:
                redis_ok = False
                redis_reason = f"{type(exc).__name__}: {exc}"
        else:
            redis_ok = False
            redis_reason = "REDIS_URL not configured"
        add_check("redis", redis_ok, redis_reason, optional=not redis_configured)

        binary_details: dict[str, Any] = {}
        missing_binaries: list[str] = []
        for binary in REQUIRED_BINARIES:
            capability = _check_binary(binary)
            binary_details[binary] = capability.as_dict()
            if not capability.available:
                missing_binaries.append(binary)
        binaries_ok = not missing_binaries
        binaries_reason = (
            "all required binaries present"
            if binaries_ok
            else f"missing: {', '.join(missing_binaries)}"
        )
        add_check(
            "binaries.required",
            binaries_ok,
            binaries_reason,
            optional=False,
            detail=binary_details,
        )

        artifacts_ok, artifacts_reason = _ensure_directory(config.artifacts_path)
        add_check(
            "storage.artifacts_dir",
            artifacts_ok,
            artifacts_reason,
            optional=False,
            detail={"path": str(config.artifacts_path)},
        )

        artifacts_write = _check_artifact_storage(config.artifacts_path)
        add_check(
            "storage.artifacts_write",
            artifacts_write.available,
            artifacts_write.reason,
            optional=False,
            detail=artifacts_write.detail,
        )

        fingerprint_found = None
        for candidate in DEFAULT_TAKEOVER_FINGERPRINT_PATHS:
            if candidate.exists():
                fingerprint_found = candidate
                break
        storage_detail = {
            "artifacts_path": str(config.artifacts_path),
            "fingerprints_path": str(fingerprint_found) if fingerprint_found else None,
            "fingerprints_checked": [
                str(path) for path in DEFAULT_TAKEOVER_FINGERPRINT_PATHS
            ],
        }
        add_check(
            "storage.paths",
            fingerprint_found is not None,
            "fingerprint data available"
            if fingerprint_found
            else "fingerprint data not found",
            optional=True,
            detail=storage_detail,
        )

        ai_snapshot = _ai_config_snapshot(config)
        ai_available = (
            ai_snapshot["gemini_api_key_configured"]
            or ai_snapshot["anthropic_api_key_configured"]
            or ai_snapshot["openai_compatible_configured"]
            or (
                ai_snapshot["use_vertex_iam"]
                and ai_snapshot["gcp_project_id_configured"]
            )
        )
        add_check(
            "ai.configuration",
            ai_available,
            "AI provider configured" if ai_available else "no AI provider configured",
            optional=True,
            detail=ai_snapshot,
        )

        add_check(
            "ai.gemini_api_key",
            ai_snapshot["gemini_api_key_configured"],
            "GEMINI_API_KEY configured"
            if ai_snapshot["gemini_api_key_configured"]
            else "GEMINI_API_KEY not set",
            optional=True,
        )

        vertex_detail = {
            "use_vertex_iam": ai_snapshot["use_vertex_iam"],
            "gcp_project_id_configured": ai_snapshot["gcp_project_id_configured"],
            "adc_path": ai_snapshot["adc_path"],
            "adc_present": ai_snapshot["adc_present"],
            "google_application_credentials_set": ai_snapshot[
                "google_application_credentials_set"
            ],
        }
        if not ai_snapshot["use_vertex_iam"]:
            checks.append(
                DoctorCheck(
                    name="ai.vertex_iam",
                    status="warn",
                    reason="USE_VERTEX_IAM not enabled",
                    detail=vertex_detail,
                )
            )
        elif not ai_snapshot["gcp_project_id_configured"]:
            checks.append(
                DoctorCheck(
                    name="ai.vertex_iam",
                    status="fail",
                    reason="GCP_PROJECT_ID not set",
                    detail=vertex_detail,
                )
            )
        elif (
            not ai_snapshot["adc_present"]
            and not ai_snapshot["google_application_credentials_set"]
        ):
            checks.append(
                DoctorCheck(
                    name="ai.vertex_iam",
                    status="warn",
                    reason="credentials file not found; rely on metadata or workload identity",
                    detail=vertex_detail,
                )
            )
        else:
            checks.append(
                DoctorCheck(
                    name="ai.vertex_iam",
                    status="ok",
                    reason="Vertex IAM configured",
                    detail=vertex_detail,
                )
            )

        env_detail = {
            "DATABASE_URL": bool(os.environ.get("DATABASE_URL")),
            "REDIS_URL": bool(os.environ.get("REDIS_URL")),
            "GEMINI_API_KEY": bool(os.environ.get("GEMINI_API_KEY")),
            "ANTHROPIC_API_KEY": bool(os.environ.get("ANTHROPIC_API_KEY")),
            "USE_VERTEX_IAM": bool(os.environ.get("USE_VERTEX_IAM")),
            "GCP_PROJECT_ID": bool(os.environ.get("GCP_PROJECT_ID")),
            "GCP_LOCATION": bool(os.environ.get("GCP_LOCATION")),
            "GOOGLE_APPLICATION_CREDENTIALS": bool(
                os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
            ),
        }
        add_check(
            "environment",
            True,
            "environment snapshot captured",
            optional=True,
            detail=env_detail,
        )

        summary = _summarize_checks(checks)
        return {
            "status": "healthy" if summary["fail"] == 0 else "degraded",
            "created_at": created_at,
            "summary": summary,
            "checks": [check.as_dict() for check in checks],
            "human": _human_lines(checks),
        }
    except Exception as exc:
        log.error("doctor_report_failed", error=str(exc), error_type=type(exc).__name__)
        fallback = DoctorCheck(
            name="doctor_report",
            status="fail",
            reason=f"{type(exc).__name__}: {exc}",
        )
        return {
            "status": "degraded",
            "created_at": created_at,
            "summary": {"ok": 0, "warn": 0, "fail": 1},
            "checks": [fallback.as_dict()],
            "human": _human_lines([fallback]),
        }


def env_flag(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.lower() in {"1", "true", "yes", "on"}
