from __future__ import annotations

import os
import time
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter

from config import settings
from recon.capabilities import build_registry, doctor_report, registry

router = APIRouter()

_STARTED_AT = datetime.now(UTC)
_STARTED_MONOTONIC = time.monotonic()
_APP_VERSION = os.environ.get("RECONAI_VERSION", "3.0")


def _uptime_seconds() -> int | None:
    try:
        return max(0, int(time.monotonic() - _STARTED_MONOTONIC))
    except Exception:
        return None


def _capabilities_snapshot() -> dict[str, dict[str, Any]]:
    if not registry.all():
        build_registry(settings)
    return registry.summary()


def _source_lists(caps: dict[str, dict[str, Any]]) -> tuple[list[str], list[str]]:
    configured: list[str] = []
    missing: list[str] = []
    for name, info in sorted(caps.items()):
        if not name.startswith("source."):
            continue
        source_name = name.split(".", 1)[1]
        if info.get("available"):
            configured.append(source_name)
        else:
            missing.append(source_name)
    return configured, missing


def _status_from_check(check: dict[str, Any] | None) -> dict[str, Any]:
    if not check:
        return {"available": False, "status": "unknown", "reason": "not checked"}
    return {
        "available": check.get("status") == "ok",
        "status": check.get("status", "unknown"),
        "reason": check.get("reason", ""),
    }


def _find_check(doctor: dict[str, Any], name: str) -> dict[str, Any] | None:
    for check in doctor.get("checks", []):
        if check.get("name") == name:
            return check
    return None


@router.get("/health")
async def health() -> dict[str, Any]:
    caps = _capabilities_snapshot()
    configured_sources, missing_sources = _source_lists(caps)

    doctor = await doctor_report(settings)
    database = _status_from_check(_find_check(doctor, "database"))
    redis = _status_from_check(_find_check(doctor, "redis"))

    ai_providers = {
        "gemini": caps.get("ai.gemini", {}).get("available", False),
        "claude": caps.get("ai.claude", {}).get("available", False),
        "vertex_iam": caps.get("ai.vertex_iam", {}).get("available", False),
    }
    ai_available = any(ai_providers.values())
    ai_status = {
        "available": ai_available,
        "providers": ai_providers,
        "reason": "AI provider configured" if ai_available else "no AI provider configured",
    }

    summary = doctor.get("summary", {})
    app_status = "healthy" if summary.get("fail", 1) == 0 else "degraded"
    uptime_seconds = _uptime_seconds()

    response: dict[str, Any] = {
        "status": app_status,
        "database": database,
        "redis": redis,
        "ai": ai_status,
        "sources": {
            "configured": configured_sources,
            "missing": missing_sources,
        },
        "version": {
            "app": _APP_VERSION,
            "api": "3.0",
        },
        "uptime_seconds": uptime_seconds,
        "started_at": _STARTED_AT.isoformat(),
        "capabilities": caps,
        "doctor": doctor,
    }

    return response
