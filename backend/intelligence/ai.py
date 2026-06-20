from __future__ import annotations

import asyncio
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import structlog

from config import settings

log = structlog.get_logger()

GEMINI_API_URL = (
    "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
)
VERTEX_API_URL = (
    "https://{location}-aiplatform.googleapis.com/v1/projects/{project}/locations/"
    "{location}/publishers/google/models/{model}:generateContent"
)
ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"
GOOGLE_CLOUD_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
METADATA_TOKEN_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/"
    "default/token"
)

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash"
DEFAULT_CLAUDE_MODEL = "claude-sonnet-4-20250514"
DEFAULT_TIMEOUT_SECONDS = 45
MAX_CONCURRENT_CALLS = 5
MAX_BATCH_FINDINGS = 30
MAX_BATCH_ASSETS = 50

_llm_semaphore = asyncio.Semaphore(MAX_CONCURRENT_CALLS)


class AIUnavailableError(RuntimeError):
    """Raised internally when no configured provider can serve a request."""


class AIProviderError(RuntimeError):
    """Raised internally for a single provider failure."""


@dataclass(frozen=True)
class AIConfig:
    gemini_model: str
    use_vertex_iam: bool
    gcp_project_id: str
    gcp_location: str
    gemini_api_key: str
    anthropic_api_key: str
    anthropic_model: str
    openai_api_key: str
    openai_api_base: str
    openai_model_name: str
    timeout_seconds: int


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _env_bool(name: str, default: bool = False) -> bool:
    value = _env(name)
    if not value:
        return default
    return value.lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    value = _env(name)
    if not value:
        return default
    try:
        return int(value)
    except ValueError:
        log.warning("ai_config_invalid_int", name=name, value=value, default=default)
        return default


def _config() -> AIConfig:
    return AIConfig(
        gemini_model=_env("GEMINI_MODEL", DEFAULT_GEMINI_MODEL) or DEFAULT_GEMINI_MODEL,
        use_vertex_iam=_env_bool("USE_VERTEX_IAM", False),
        gcp_project_id=_env("GCP_PROJECT_ID"),
        gcp_location=_env("GCP_LOCATION", "us-central1") or "us-central1",
        gemini_api_key=_env("GEMINI_API_KEY", settings.gemini_api_key),
        anthropic_api_key=_env("ANTHROPIC_API_KEY", settings.anthropic_api_key),
        anthropic_model=_env("ANTHROPIC_MODEL", DEFAULT_CLAUDE_MODEL)
        or DEFAULT_CLAUDE_MODEL,
        openai_api_key=_env("AI_API_KEY", settings.ai_api_key),
        openai_api_base=_env("AI_API_BASE", settings.ai_api_base),
        openai_model_name=_env("AI_MODEL_NAME", settings.ai_model_name),
        timeout_seconds=max(1, _env_int("AI_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS)),
    )


def _has_vertex(config: AIConfig | None = None) -> bool:
    cfg = config or _config()
    return cfg.use_vertex_iam and bool(cfg.gcp_project_id)


def _has_gemini_key(config: AIConfig | None = None) -> bool:
    cfg = config or _config()
    return bool(cfg.gemini_api_key)


def _has_claude(config: AIConfig | None = None) -> bool:
    cfg = config or _config()
    return bool(cfg.anthropic_api_key)


def _has_openai_compatible(config: AIConfig | None = None) -> bool:
    cfg = config or _config()
    return bool(cfg.openai_api_key and cfg.openai_api_base and cfg.openai_model_name)


def ai_available() -> bool:
    cfg = _config()
    return (
        _has_vertex(cfg)
        or _has_gemini_key(cfg)
        or _has_claude(cfg)
        or _has_openai_compatible(cfg)
    )


def available_providers() -> dict[str, bool]:
    cfg = _config()
    return {
        "vertex_iam": _has_vertex(cfg),
        "gemini_api_key": _has_gemini_key(cfg),
        "claude": _has_claude(cfg),
        "openai_compatible": _has_openai_compatible(cfg),
    }


def _extract_text(payload: dict[str, Any]) -> str:
    candidates = payload.get("candidates") or []
    if candidates:
        parts = candidates[0].get("content", {}).get("parts") or []
        text = "".join(str(part.get("text", "")) for part in parts)
        if text.strip():
            return text

    choices = payload.get("choices") or []
    if choices:
        message = choices[0].get("message", {})
        text = message.get("content", "")
        if isinstance(text, list):
            text = "".join(
                str(part.get("text", "")) for part in text if isinstance(part, dict)
            )
        if str(text).strip():
            return str(text)

    content = payload.get("content") or []
    if content:
        text = "".join(str(part.get("text", "")) for part in content)
        if text.strip():
            return text

    raise AIProviderError("provider returned no text")


def _post_json_sync(
    url: str,
    *,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "content-type": "application/json",
            **(headers or {}),
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
            raw = response.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        body = exc.read(1024).decode("utf-8", errors="replace")
        raise AIProviderError(f"HTTP {exc.code}: {body}") from exc
    except urllib.error.URLError as exc:
        raise AIProviderError(str(exc.reason)) from exc
    except TimeoutError as exc:
        raise AIProviderError("request timed out") from exc
    except json.JSONDecodeError as exc:
        raise AIProviderError("provider returned invalid JSON") from exc


async def _post_json(
    url: str,
    *,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    return await asyncio.wait_for(
        asyncio.to_thread(
            _post_json_sync,
            url,
            payload=payload,
            headers=headers,
            timeout_seconds=timeout_seconds,
        ),
        timeout=timeout_seconds + 5,
    )


def _metadata_token_sync(timeout_seconds: int) -> str | None:
    request = urllib.request.Request(
        METADATA_TOKEN_URL,
        headers={"Metadata-Flavor": "Google"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(
            request, timeout=min(timeout_seconds, 5)
        ) as response:
            payload = json.loads(response.read().decode("utf-8", errors="replace"))
            token = str(payload.get("access_token") or "").strip()
            return token or None
    except Exception:
        return None


def _adc_path() -> Path:
    explicit = _env("GOOGLE_APPLICATION_CREDENTIALS")
    if explicit:
        return Path(explicit).expanduser()
    return Path.home() / ".config" / "gcloud" / "application_default_credentials.json"


def _authorized_user_adc_token_sync(timeout_seconds: int) -> str | None:
    path = _adc_path()
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None

    if payload.get("type") != "authorized_user":
        return None

    client_id = str(payload.get("client_id") or "")
    client_secret = str(payload.get("client_secret") or "")
    refresh_token = str(payload.get("refresh_token") or "")
    if not client_id or not client_secret or not refresh_token:
        return None

    body = urllib.parse.urlencode(
        {
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        }
    ).encode("utf-8")
    request = urllib.request.Request(
        "https://oauth2.googleapis.com/token",
        data=body,
        headers={"content-type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(
            request, timeout=min(timeout_seconds, 10)
        ) as response:
            token_payload = json.loads(
                response.read().decode("utf-8", errors="replace")
            )
            token = str(token_payload.get("access_token") or "").strip()
            return token or None
    except Exception as exc:
        log.warning(
            "vertex_adc_authorized_user_token_failed",
            path=str(path),
            error=str(exc),
            error_type=type(exc).__name__,
        )
        return None


def _google_auth_token_sync(timeout_seconds: int) -> str | None:
    try:
        import google.auth  # type: ignore[import-not-found]
        from google.auth.transport.requests import Request  # type: ignore[import-not-found]
    except Exception:
        return None

    try:
        credentials, _ = google.auth.default(scopes=[GOOGLE_CLOUD_SCOPE])
        credentials.refresh(Request())
        token = str(getattr(credentials, "token", "") or "").strip()
        return token or None
    except Exception as exc:
        log.warning(
            "vertex_adc_token_failed",
            error=str(exc),
            error_type=type(exc).__name__,
            timeout_seconds=timeout_seconds,
        )
        return None


async def _vertex_access_token(timeout_seconds: int) -> str:
    token = await asyncio.to_thread(_google_auth_token_sync, timeout_seconds)
    if token:
        return token

    token = await asyncio.to_thread(_authorized_user_adc_token_sync, timeout_seconds)
    if token:
        return token

    token = await asyncio.to_thread(_metadata_token_sync, timeout_seconds)
    if token:
        return token

    raise AIUnavailableError(
        "Vertex IAM selected but no ADC or metadata token is available"
    )


def _gemini_payload(prompt: str, max_tokens: int, temperature: float) -> dict[str, Any]:
    return {
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {
            "maxOutputTokens": max_tokens,
            "temperature": temperature,
        },
    }


async def _call_vertex(
    prompt: str,
    *,
    max_tokens: int = 2048,
    temperature: float = 0.1,
    config: AIConfig | None = None,
) -> str:
    cfg = config or _config()
    if not _has_vertex(cfg):
        raise AIUnavailableError("Vertex IAM is not configured")

    token = await _vertex_access_token(cfg.timeout_seconds)
    url = VERTEX_API_URL.format(
        location=cfg.gcp_location,
        project=cfg.gcp_project_id,
        model=cfg.gemini_model,
    )
    t0 = time.monotonic()
    async with _llm_semaphore:
        payload = await _post_json(
            url,
            payload=_gemini_payload(prompt, max_tokens, temperature),
            headers={"Authorization": f"Bearer {token}"},
            timeout_seconds=cfg.timeout_seconds,
        )
    text = _extract_text(payload)
    log.info(
        "llm_call_complete",
        provider="vertex_iam",
        model=cfg.gemini_model,
        duration_ms=int((time.monotonic() - t0) * 1000),
        input_chars=len(prompt),
        output_chars=len(text),
    )
    return text


async def _call_gemini_api_key(
    prompt: str,
    *,
    max_tokens: int = 2048,
    temperature: float = 0.1,
    config: AIConfig | None = None,
) -> str:
    cfg = config or _config()
    if not _has_gemini_key(cfg):
        raise AIUnavailableError("Gemini API key is not configured")

    url = f"{GEMINI_API_URL.format(model=cfg.gemini_model)}?key={cfg.gemini_api_key}"
    t0 = time.monotonic()
    async with _llm_semaphore:
        payload = await _post_json(
            url,
            payload=_gemini_payload(prompt, max_tokens, temperature),
            timeout_seconds=cfg.timeout_seconds,
        )
    text = _extract_text(payload)
    log.info(
        "llm_call_complete",
        provider="gemini_api_key",
        model=cfg.gemini_model,
        duration_ms=int((time.monotonic() - t0) * 1000),
        input_chars=len(prompt),
        output_chars=len(text),
    )
    return text


async def _call_claude(
    system: str,
    user: str,
    *,
    max_tokens: int = 2048,
    temperature: float = 0.1,
    config: AIConfig | None = None,
) -> str:
    cfg = config or _config()
    if not _has_claude(cfg):
        raise AIUnavailableError("Claude is not configured")

    t0 = time.monotonic()
    async with _llm_semaphore:
        payload = await _post_json(
            ANTHROPIC_URL,
            payload={
                "model": cfg.anthropic_model,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            },
            headers={
                "x-api-key": cfg.anthropic_api_key,
                "anthropic-version": "2023-06-01",
            },
            timeout_seconds=cfg.timeout_seconds,
        )
    text = _extract_text(payload)
    log.info(
        "llm_call_complete",
        provider="claude",
        model=cfg.anthropic_model,
        duration_ms=int((time.monotonic() - t0) * 1000),
        input_chars=len(system) + len(user),
        output_chars=len(text),
    )
    return text


async def _call_openai_compatible(
    system: str,
    user: str,
    *,
    max_tokens: int = 2048,
    temperature: float = 0.1,
    config: AIConfig | None = None,
) -> str:
    cfg = config or _config()
    if not _has_openai_compatible(cfg):
        raise AIUnavailableError("OpenAI-compatible provider is not configured")

    url = cfg.openai_api_base.rstrip("/")
    if not url.endswith("/chat/completions"):
        url = f"{url}/chat/completions"
    t0 = time.monotonic()
    async with _llm_semaphore:
        payload = await _post_json(
            url,
            payload={
                "model": cfg.openai_model_name,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            },
            headers={"Authorization": f"Bearer {cfg.openai_api_key}"},
            timeout_seconds=cfg.timeout_seconds,
        )
    text = _extract_text(payload)
    log.info(
        "llm_call_complete",
        provider="openai_compatible",
        model=cfg.openai_model_name,
        duration_ms=int((time.monotonic() - t0) * 1000),
        input_chars=len(system) + len(user),
        output_chars=len(text),
    )
    return text


async def _call_gemini(
    prompt: str,
    *,
    max_tokens: int = 2048,
    temperature: float = 0.1,
    config: AIConfig | None = None,
) -> str:
    cfg = config or _config()
    errors: list[str] = []

    if _has_vertex(cfg):
        try:
            return await _call_vertex(
                prompt,
                max_tokens=max_tokens,
                temperature=temperature,
                config=cfg,
            )
        except Exception as exc:
            errors.append(f"vertex_iam: {type(exc).__name__}: {exc}")
            log.warning(
                "llm_provider_failed",
                provider="vertex_iam",
                model=cfg.gemini_model,
                error=str(exc),
                error_type=type(exc).__name__,
            )

    if _has_gemini_key(cfg):
        try:
            return await _call_gemini_api_key(
                prompt,
                max_tokens=max_tokens,
                temperature=temperature,
                config=cfg,
            )
        except Exception as exc:
            errors.append(f"gemini_api_key: {type(exc).__name__}: {exc}")
            log.warning(
                "llm_provider_failed",
                provider="gemini_api_key",
                model=cfg.gemini_model,
                error=str(exc),
                error_type=type(exc).__name__,
            )

    raise AIUnavailableError("; ".join(errors) or "Gemini is not configured")


class AIProviderAdapter:
    name = "provider"

    def configured(self, config: AIConfig) -> bool:
        raise NotImplementedError

    async def generate(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int,
        temperature: float,
        config: AIConfig,
    ) -> str:
        raise NotImplementedError


class GeminiAdapter(AIProviderAdapter):
    name = "gemini"

    def configured(self, config: AIConfig) -> bool:
        return _has_vertex(config) or _has_gemini_key(config)

    async def generate(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int,
        temperature: float,
        config: AIConfig,
    ) -> str:
        prompt = f"{system.strip()}\n\n{user.strip()}".strip()
        return await _call_gemini(
            prompt,
            max_tokens=max_tokens,
            temperature=temperature,
            config=config,
        )


class ClaudeAdapter(AIProviderAdapter):
    name = "claude"

    def configured(self, config: AIConfig) -> bool:
        return _has_claude(config)

    async def generate(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int,
        temperature: float,
        config: AIConfig,
    ) -> str:
        return await _call_claude(
            system,
            user,
            max_tokens=max_tokens,
            temperature=temperature,
            config=config,
        )


class OpenAICompatibleAdapter(AIProviderAdapter):
    name = "openai_compatible"

    def configured(self, config: AIConfig) -> bool:
        return _has_openai_compatible(config)

    async def generate(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int,
        temperature: float,
        config: AIConfig,
    ) -> str:
        return await _call_openai_compatible(
            system,
            user,
            max_tokens=max_tokens,
            temperature=temperature,
            config=config,
        )


async def _call_preferred(
    system: str,
    user: str,
    *,
    prefer_claude: bool = False,
    max_tokens: int = 2048,
    temperature: float = 0.1,
) -> str:
    cfg = _config()
    gemini = GeminiAdapter()
    claude = ClaudeAdapter()
    openai = OpenAICompatibleAdapter()
    providers = (claude, gemini, openai) if prefer_claude else (gemini, claude, openai)
    errors: list[str] = []
    for provider in providers:
        if not provider.configured(cfg):
            errors.append(f"{provider.name}: not configured")
            continue
        try:
            return await provider.generate(
                system,
                user,
                max_tokens=max_tokens,
                temperature=temperature,
                config=cfg,
            )
        except Exception as exc:
            errors.append(f"{provider.name}: {type(exc).__name__}: {exc}")
            log.warning(
                "llm_provider_failed",
                provider=provider.name,
                error=str(exc),
                error_type=type(exc).__name__,
            )
    raise AIUnavailableError("; ".join(errors) or "No LLM provider configured")


def _parse_json(raw: str, context: str = "") -> dict[str, Any] | list[Any] | None:
    text = raw.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        for start_char, end_char in (("[", "]"), ("{", "}")):
            start = text.find(start_char)
            end = text.rfind(end_char)
            if start >= 0 and end > start:
                try:
                    return json.loads(text[start : end + 1])
                except json.JSONDecodeError:
                    continue

    log.warning("llm_json_parse_failed", context=context, raw_preview=raw[:160])
    return None


def _text(value: Any, max_chars: int = 1200) -> str:
    if value is None:
        return ""
    rendered = str(value)
    return rendered[:max_chars]


def _json_default(value: Any) -> Any:
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def _finding_to_dict(finding: Any) -> dict[str, Any]:
    return {
        "id": getattr(finding, "id", None),
        "type": getattr(finding, "finding_type", ""),
        "title": getattr(finding, "title", ""),
        "description": _text(getattr(finding, "description", ""), 500),
        "asset": getattr(finding, "asset_value", ""),
        "severity": getattr(finding, "severity", ""),
        "confidence": getattr(finding, "confidence", ""),
        "status": getattr(finding, "status", ""),
        "is_new": bool(getattr(finding, "is_new", False)),
        "evidence": getattr(finding, "evidence", None),
    }


def _asset_to_dict(asset: Any) -> dict[str, Any]:
    return {
        "id": getattr(asset, "id", None),
        "value": getattr(asset, "value", ""),
        "asset_type": getattr(asset, "asset_type", ""),
        "is_alive": bool(getattr(asset, "is_alive", False)),
        "cloud_provider": getattr(asset, "cloud_provider", ""),
        "http_status": getattr(asset, "http_status", None),
        "https_status": getattr(asset, "https_status", None),
        "title": getattr(asset, "https_title", "") or getattr(asset, "http_title", ""),
        "technologies": list(getattr(asset, "technologies", []) or []),
        "tags": list(getattr(asset, "tags", []) or []),
        "interest_score": getattr(asset, "interest_score", 0),
        "is_takeover_candidate": bool(getattr(asset, "is_takeover_candidate", False)),
        "takeover_service": getattr(asset, "takeover_service", ""),
        "takeover_confidence": getattr(asset, "takeover_confidence", ""),
    }


def _fallback_priority(finding: Any) -> dict[str, Any]:
    severity = str(getattr(finding, "severity", "info") or "info").lower()
    base = {
        "critical": 90,
        "high": 75,
        "medium": 50,
        "low": 25,
        "info": 10,
    }.get(severity, 10)
    if getattr(finding, "finding_type", "") == "takeover_candidate":
        base = max(base, 80)
    if str(getattr(finding, "confidence", "")).lower() == "low":
        base = min(base, 45)

    return {
        "id": getattr(finding, "id", None),
        "priority_score": max(0, min(100, base)),
        "bounty_likelihood": "high"
        if base >= 70
        else "medium"
        if base >= 40
        else "low",
        "reasoning": "Heuristic fallback priority because AI scoring is unavailable.",
        "suggested_action": "Review the finding evidence and verify it manually.",
    }


def finding_heuristic_score(finding: Any) -> int:
    return int(_fallback_priority(finding)["priority_score"])


def _normalize_priority_result(
    raw: dict[str, Any], fallback: dict[str, Any]
) -> dict[str, Any]:
    try:
        score = int(raw.get("priority_score", fallback["priority_score"]))
    except (TypeError, ValueError):
        score = int(fallback["priority_score"])
    likelihood = str(
        raw.get("bounty_likelihood", fallback["bounty_likelihood"])
    ).lower()
    if likelihood not in {"low", "medium", "high", "very_high"}:
        likelihood = fallback["bounty_likelihood"]
    return {
        "id": raw.get("id", fallback["id"]),
        "priority_score": max(0, min(100, score)),
        "bounty_likelihood": likelihood,
        "reasoning": _text(raw.get("reasoning", fallback["reasoning"]), 500),
        "suggested_action": _text(
            raw.get("suggested_action", fallback["suggested_action"]),
            500,
        ),
    }


async def prioritize_findings_batch(
    findings: list[Any],
    target_name: str = "",
    *,
    strict: bool = False,
) -> list[dict[str, Any]]:
    selected = list(findings[:MAX_BATCH_FINDINGS])
    fallbacks = [_fallback_priority(finding) for finding in selected]
    if not selected:
        return []

    system = (
        "You are an experienced bug bounty hunter scoring recon findings. "
        "Score each finding on its potential to result in a valid paid vulnerability report. "
        "Be realistic and conservative. Respond only in valid JSON."
    )
    user = (
        f"Target: {target_name or 'unknown'}\n"
        f"Findings:\n{json.dumps([_finding_to_dict(f) for f in selected], default=_json_default)}\n\n"
        "Return a JSON array in the same order. Each object must contain: "
        "id, priority_score integer 0-100, bounty_likelihood low|medium|high|very_high, "
        "reasoning, suggested_action. Verification only; no exploitation steps."
    )

    try:
        raw = await _call_preferred(system, user, max_tokens=2048, temperature=0.1)
        parsed = _parse_json(raw, context="prioritize_findings_batch")
        if not isinstance(parsed, list):
            raise ValueError("priority response was not a JSON array")

        results: list[dict[str, Any]] = []
        for index, fallback in enumerate(fallbacks):
            item = (
                parsed[index]
                if index < len(parsed) and isinstance(parsed[index], dict)
                else {}
            )
            results.append(_normalize_priority_result(item, fallback))
        return results
    except Exception as exc:
        if strict:
            raise
        log.warning(
            "ai_prioritize_findings_degraded",
            target_name=target_name,
            count=len(selected),
            error=str(exc),
            error_type=type(exc).__name__,
        )
        return fallbacks


async def explain_finding(
    finding: Any, asset: Any | None = None
) -> dict[str, Any] | None:
    system = (
        "You explain recon findings to security researchers. Be concise, specific, "
        "and focused on passive verification. Do not suggest exploitation."
    )
    user = (
        "Explain this finding as JSON with keys explanation, impact, verification_steps, "
        "false_positive_notes, and suggested_action.\n\n"
        f"Finding: {json.dumps(_finding_to_dict(finding), default=_json_default)}\n"
        f"Asset: {json.dumps(_asset_to_dict(asset), default=_json_default) if asset else '{}'}"
    )
    try:
        raw = await _call_preferred(system, user, max_tokens=1024, temperature=0.1)
        parsed = _parse_json(raw, context="explain_finding")
        return parsed if isinstance(parsed, dict) else None
    except Exception as exc:
        log.warning(
            "ai_finding_explanation_failed",
            finding_id=getattr(finding, "id", None),
            error=str(exc),
            error_type=type(exc).__name__,
        )
        return None


async def summarize_findings(
    findings: list[Any],
    target_name: str = "",
) -> str:
    if not findings:
        return "No findings were available to summarize."

    severity_counts = Counter(
        getattr(finding, "severity", "info") for finding in findings
    )
    system = (
        "You summarize recon findings for a bug bounty workflow. Keep it short, "
        "specific, and action-oriented. Use Markdown."
    )
    user = (
        f"Target: {target_name or 'unknown'}\n"
        f"Severity counts: {dict(severity_counts)}\n"
        f"Findings: {json.dumps([_finding_to_dict(f) for f in findings[:25]], default=_json_default)}\n\n"
        "Write sections: ## Summary, ## Highest Priority, ## Verification Plan."
    )
    try:
        return await _call_preferred(system, user, max_tokens=1200, temperature=0.2)
    except Exception as exc:
        log.warning(
            "ai_findings_summary_failed",
            target_name=target_name,
            count=len(findings),
            error=str(exc),
            error_type=type(exc).__name__,
        )
        high = sum(
            1
            for finding in findings
            if getattr(finding, "severity", "") in {"critical", "high"}
        )
        return f"## Summary\n{len(findings)} findings were observed, including {high} high or critical findings. AI summary unavailable."


async def explain_takeover_candidate(
    asset: Any, finding: Any | None = None
) -> dict[str, Any] | None:
    system = (
        "You are a senior bug bounty hunter specializing in subdomain takeovers. "
        "Explain what was found and how to verify it passively. Never suggest claiming "
        "domains, registering services, or taking control of anything. Respond only in JSON."
    )
    evidence = getattr(finding, "evidence", None) if finding is not None else None
    user = (
        f"Asset: {json.dumps(_asset_to_dict(asset), default=_json_default)}\n"
        f"CNAME: {getattr(asset, 'cname', '')}\n"
        f"CNAME chain: {list(getattr(asset, 'cname_chain', []) or [])}\n"
        f"Takeover evidence: {json.dumps(evidence, default=_json_default)}\n\n"
        "Return JSON with explanation, why_interesting, verification_steps, "
        "false_positive_indicators, and similar_reports."
    )
    try:
        raw = await _call_preferred(
            system,
            user,
            prefer_claude=True,
            max_tokens=1200,
            temperature=0.1,
        )
        parsed = _parse_json(raw, context="explain_takeover_candidate")
        return parsed if isinstance(parsed, dict) else None
    except Exception as exc:
        log.warning(
            "ai_takeover_explanation_failed",
            asset=getattr(asset, "value", ""),
            finding_id=getattr(finding, "id", None) if finding is not None else None,
            error=str(exc),
            error_type=type(exc).__name__,
        )
        return None


async def explain_takeover(
    asset: Any, finding: Any | None = None
) -> dict[str, Any] | None:
    return await explain_takeover_candidate(asset, finding)


def _fallback_asset_priority(asset: Any) -> dict[str, Any]:
    score = int(getattr(asset, "interest_score", 0) or 0)
    if getattr(asset, "is_takeover_candidate", False):
        score = max(score, 85)
    if getattr(asset, "has_admin_panel", False):
        score = max(score, 70)
    if "staging" in set(getattr(asset, "tags", []) or []):
        score = max(score, 55)
    return {
        "asset_id": getattr(asset, "id", None),
        "asset": getattr(asset, "value", ""),
        "priority_score": max(0, min(100, score)),
        "priority": "high" if score >= 70 else "medium" if score >= 40 else "low",
        "reasoning": "Heuristic fallback priority because AI prioritization is unavailable.",
        "suggested_action": "Review exposed services, tags, and recent changes.",
    }


async def prioritize_assets(
    assets: list[Any],
    target_name: str = "",
    *,
    strict: bool = False,
) -> list[dict[str, Any]]:
    selected = list(assets[:MAX_BATCH_ASSETS])
    fallbacks = [_fallback_asset_priority(asset) for asset in selected]
    if not selected:
        return []

    system = (
        "You prioritize discovered assets for authorized security testing. "
        "Use only the provided metadata. Respond only in valid JSON."
    )
    user = (
        f"Target: {target_name or 'unknown'}\n"
        f"Assets: {json.dumps([_asset_to_dict(a) for a in selected], default=_json_default)}\n\n"
        "Return a JSON array in the same order with asset_id, asset, priority_score 0-100, "
        "priority low|medium|high, reasoning, and suggested_action."
    )
    try:
        raw = await _call_preferred(system, user, max_tokens=2048, temperature=0.1)
        parsed = _parse_json(raw, context="prioritize_assets")
        if not isinstance(parsed, list):
            raise ValueError("asset priority response was not a JSON array")
        results: list[dict[str, Any]] = []
        for index, fallback in enumerate(fallbacks):
            item = (
                parsed[index]
                if index < len(parsed) and isinstance(parsed[index], dict)
                else {}
            )
            score = item.get("priority_score", fallback["priority_score"])
            try:
                score = int(score)
            except (TypeError, ValueError):
                score = fallback["priority_score"]
            priority = str(item.get("priority", fallback["priority"])).lower()
            if priority not in {"low", "medium", "high"}:
                priority = fallback["priority"]
            results.append(
                {
                    "asset_id": item.get("asset_id", fallback["asset_id"]),
                    "asset": item.get("asset", fallback["asset"]),
                    "priority_score": max(0, min(100, score)),
                    "priority": priority,
                    "reasoning": _text(
                        item.get("reasoning", fallback["reasoning"]), 500
                    ),
                    "suggested_action": _text(
                        item.get("suggested_action", fallback["suggested_action"]),
                        500,
                    ),
                }
            )
        return results
    except Exception as exc:
        if strict:
            raise
        log.warning(
            "ai_asset_prioritization_degraded",
            target_name=target_name,
            count=len(selected),
            error=str(exc),
            error_type=type(exc).__name__,
        )
        return fallbacks


async def cluster_assets(
    assets: list[Any],
    target_name: str = "",
) -> list[dict[str, Any]]:
    selected = list(assets[:MAX_BATCH_ASSETS])
    if not selected:
        return []

    fallback_clusters = _heuristic_asset_clusters(selected)
    system = (
        "You cluster recon assets into useful testing groups. Use only supplied metadata. "
        "Respond only in valid JSON."
    )
    user = (
        f"Target: {target_name or 'unknown'}\n"
        f"Assets: {json.dumps([_asset_to_dict(a) for a in selected], default=_json_default)}\n\n"
        "Return a JSON array of clusters. Each cluster needs name, rationale, asset_ids, "
        "assets, and suggested_focus."
    )
    try:
        raw = await _call_preferred(system, user, max_tokens=2048, temperature=0.2)
        parsed = _parse_json(raw, context="cluster_assets")
        if not isinstance(parsed, list):
            raise ValueError("cluster response was not a JSON array")
        clusters = [item for item in parsed if isinstance(item, dict)]
        return clusters or fallback_clusters
    except Exception as exc:
        log.warning(
            "ai_asset_clustering_degraded",
            target_name=target_name,
            count=len(selected),
            error=str(exc),
            error_type=type(exc).__name__,
        )
        return fallback_clusters


def _heuristic_asset_clusters(assets: list[Any]) -> list[dict[str, Any]]:
    groups: dict[str, list[Any]] = {
        "Takeover Candidates": [],
        "Admin and Login Surfaces": [],
        "Cloud Assets": [],
        "Staging and Test": [],
        "Other Assets": [],
    }
    for asset in assets:
        tags = set(getattr(asset, "tags", []) or [])
        if getattr(asset, "is_takeover_candidate", False):
            groups["Takeover Candidates"].append(asset)
        elif getattr(asset, "has_admin_panel", False) or tags.intersection(
            {"admin", "login", "auth"}
        ):
            groups["Admin and Login Surfaces"].append(asset)
        elif getattr(asset, "cloud_provider", "") or "cloud" in tags:
            groups["Cloud Assets"].append(asset)
        elif tags.intersection({"staging", "dev", "test"}):
            groups["Staging and Test"].append(asset)
        else:
            groups["Other Assets"].append(asset)

    clusters: list[dict[str, Any]] = []
    for name, grouped_assets in groups.items():
        if not grouped_assets:
            continue
        clusters.append(
            {
                "name": name,
                "rationale": "Heuristic fallback cluster based on tags and asset metadata.",
                "asset_ids": [getattr(asset, "id", None) for asset in grouped_assets],
                "assets": [getattr(asset, "value", "") for asset in grouped_assets],
                "suggested_focus": "Review exposed services and verify current ownership/state.",
            }
        )
    return clusters


async def generate_scan_summary(
    scan_stats: dict[str, Any], *, strict: bool = False
) -> str:
    target_name = str(
        scan_stats.get("target_name") or scan_stats.get("target") or "target"
    )
    fallback = (
        f"## Summary\nScan complete for {target_name}. "
        f"{scan_stats.get('total_subdomains', scan_stats.get('total_assets', 0))} assets were observed, "
        f"with {scan_stats.get('takeover_count', 0)} takeover candidates and "
        f"{scan_stats.get('high_finding_count', 0)} high or critical findings. "
        "AI summary unavailable."
    )
    system = (
        "You are a security intelligence analyst writing a recon scan summary for a bug bounty hunter. "
        "Be concise, actionable, and specific. Format as clean Markdown under 400 words."
    )
    user = (
        f"Scan stats:\n{json.dumps(scan_stats, default=_json_default)}\n\n"
        "Write exactly these sections where applicable: ## Summary, "
        "## Investigate Immediately, ## Notable Changes, ## Suggested Next Steps."
    )
    try:
        return await _call_preferred(system, user, max_tokens=1400, temperature=0.2)
    except Exception as exc:
        if strict:
            raise
        log.warning(
            "ai_scan_summary_degraded",
            target_name=target_name,
            error=str(exc),
            error_type=type(exc).__name__,
        )
        return fallback


async def generate_full_report(
    target: Any, findings: list[Any], assets: list[Any]
) -> str:
    system = (
        "You are a senior security researcher writing a professional attack surface assessment. "
        "Reference specific assets and findings. Use clean Markdown. Do not invent evidence."
    )
    user = (
        f"Target: {getattr(target, 'name', 'target')}\n"
        f"Root domains: {list(getattr(target, 'root_domains', []) or [])}\n"
        f"Assets: {json.dumps([_asset_to_dict(a) for a in assets[:50]], default=_json_default)}\n"
        f"Findings: {json.dumps([_finding_to_dict(f) for f in findings[:50]], default=_json_default)}\n\n"
        "Write sections: # Attack Surface Assessment, ## Executive Summary, "
        "## Asset Inventory, ## Findings, ## Takeover Candidates, ## Recommendations."
    )
    try:
        return await _call_preferred(
            system,
            user,
            prefer_claude=True,
            max_tokens=4096,
            temperature=0.2,
        )
    except Exception as exc:
        log.warning(
            "ai_full_report_degraded",
            target=getattr(target, "name", ""),
            error=str(exc),
            error_type=type(exc).__name__,
        )
        return _plaintext_report(target, findings, assets)


def _plaintext_report(target: Any, findings: list[Any], assets: list[Any]) -> str:
    high = [
        finding
        for finding in findings
        if getattr(finding, "severity", "") in {"critical", "high"}
    ]
    takeovers = [
        finding
        for finding in findings
        if getattr(finding, "finding_type", "") == "takeover_candidate"
    ]
    lines = [
        f"# Attack Surface Assessment: {getattr(target, 'name', 'target')}",
        "",
        "## Executive Summary",
        (
            f"{len(assets)} assets and {len(findings)} findings were available. "
            f"{len(high)} findings are high or critical. AI report generation is unavailable."
        ),
        "",
        "## High Priority Findings",
    ]
    if high:
        lines.extend(
            f"- [{getattr(finding, 'severity', '').upper()}] "
            f"{getattr(finding, 'title', '')} - {getattr(finding, 'asset_value', '')}"
            for finding in high[:20]
        )
    else:
        lines.append("None")

    lines.extend(["", "## Takeover Candidates"])
    if takeovers:
        lines.append("| Asset | Confidence | Status |")
        lines.append("| --- | --- | --- |")
        for finding in takeovers[:20]:
            evidence = getattr(finding, "evidence", None)
            confidence = (
                evidence.get("confidence", "")
                if isinstance(evidence, dict)
                else getattr(finding, "confidence", "")
            )
            lines.append(
                f"| {getattr(finding, 'asset_value', '')} | {confidence} | "
                f"{getattr(finding, 'status', '')} |"
            )
    else:
        lines.append("None")

    lines.extend(
        [
            "",
            "## Recommendations",
            "Review high-priority findings and verify evidence manually.",
        ]
    )
    return "\n".join(lines)
