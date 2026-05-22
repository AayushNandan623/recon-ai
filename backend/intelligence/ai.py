import asyncio
import json
import os
import time

import httpx
import structlog
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

log = structlog.get_logger()

ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
_semaphore = asyncio.Semaphore(5)


def _anthropic_key() -> str:
    return os.environ.get("ANTHROPIC_API_KEY", "")


def _gemini_key() -> str:
    return os.environ.get("GEMINI_API_KEY", "")


@retry(
    stop=stop_after_attempt(3),
    wait=wait_exponential(min=2, max=30),
    retry=retry_if_exception_type((httpx.HTTPStatusError, httpx.TimeoutException)),
)
async def _claude(system: str, user: str, max_tokens: int = 2048) -> str:
    async with _semaphore:
        t0 = time.monotonic()
        async with httpx.AsyncClient(timeout=60) as client:
            response = await client.post(
                ANTHROPIC_URL,
                headers={
                    "x-api-key": _anthropic_key(),
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
                json={
                    "model": "claude-sonnet-4-20250514",
                    "max_tokens": max_tokens,
                    "system": system,
                    "messages": [{"role": "user", "content": user}],
                },
            )
            response.raise_for_status()
            text = response.json()["content"][0]["text"]
            log.info(
                "llm_call",
                model="claude",
                duration_ms=int((time.monotonic() - t0) * 1000),
                output_chars=len(text),
            )
            return text


@retry(
    stop=stop_after_attempt(3),
    wait=wait_exponential(min=2, max=30),
    retry=retry_if_exception_type((httpx.HTTPStatusError, httpx.TimeoutException)),
)
async def _gemini(prompt: str, max_tokens: int = 2048) -> str:
    async with _semaphore:
        url = GEMINI_URL.format(model="gemini-2.0-flash")
        async with httpx.AsyncClient(timeout=60) as client:
            response = await client.post(
                url,
                params={"key": _gemini_key()},
                json={
                    "contents": [{"parts": [{"text": prompt}]}],
                    "generationConfig": {"maxOutputTokens": max_tokens, "temperature": 0.1},
                },
            )
            response.raise_for_status()
            candidates = response.json().get("candidates", [])
            if not candidates:
                raise ValueError("Gemini returned no candidates")
            return candidates[0]["content"]["parts"][0]["text"]


def _parse(raw: str, context: str = "") -> dict | list | None:
    text = raw.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        end = next((i for i in range(len(lines) - 1, 0, -1) if lines[i].strip() == "```"), len(lines))
        text = "\n".join(lines[1:end]).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        for start, end in [("[", "]"), ("{", "}")]:
            i, j = text.find(start), text.rfind(end)
            if i != -1 and j > i:
                try:
                    return json.loads(text[i : j + 1])
                except json.JSONDecodeError:
                    continue
    log.warning("llm_parse_failed", context=context, raw_preview=raw[:120])
    return None


async def prioritize_findings_batch(findings: list, target_name: str) -> list[dict]:
    payload = json.dumps(
        [
            {
                "id": finding.id,
                "type": finding.finding_type,
                "title": finding.title,
                "asset": finding.asset_value,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "is_new": finding.is_new,
            }
            for finding in findings[:30]
        ],
        indent=2,
    )
    system = (
        "You are an experienced bug bounty hunter scoring recon findings. "
        "Respond ONLY in valid JSON."
    )
    user = (
        f"Score these {len(findings)} findings from {target_name}.\n{payload}\n"
        '[{"id":"...","priority_score":0,"bounty_likelihood":"low|medium|high|very_high",'
        '"reasoning":"one sentence","suggested_action":"specific verification step"}]'
    )
    if _gemini_key():
        raw = await _gemini(f"{system}\n\n{user}")
    elif _anthropic_key():
        raw = await _claude(system, user)
    else:
        raise RuntimeError("No LLM configured")
    parsed = _parse(raw, "prioritize_batch")
    if not isinstance(parsed, list):
        raise ValueError("Unexpected LLM response shape")
    return parsed


async def explain_takeover(asset, finding) -> dict | None:
    if not _anthropic_key():
        return None
    system = (
        "You are a senior bug bounty hunter specializing in subdomain takeovers. "
        "Only describe passive verification. Respond ONLY in valid JSON."
    )
    user = (
        f"Subdomain: {asset.value}\nCNAME: {asset.cname}\n"
        f"Service: {asset.takeover_service}\nEvidence: {finding.evidence}\n"
        '{"explanation":"...","why_interesting":"...",'
        '"verification_steps":["..."],"false_positive_indicators":["..."]}'
    )
    try:
        parsed = _parse(await _claude(system, user, 1024), "explain_takeover")
        return parsed if isinstance(parsed, dict) else None
    except Exception as exc:
        log.warning("explain_takeover_failed", asset=asset.value, error=str(exc))
        return None


async def generate_scan_summary(scan_stats: dict) -> str:
    prompt = (
        "Write a concise Markdown recon scan summary under 400 words.\n"
        f"Target: {scan_stats['target_name']}\n"
        f"Subdomains: {scan_stats['total_subdomains']}, alive: {scan_stats['alive_count']}, "
        f"new: {scan_stats['new_count']}\n"
        f"Takeovers: {scan_stats['takeover_count']}\nTop findings:\n{scan_stats['top_findings']}"
    )
    try:
        if _gemini_key():
            return await _gemini(prompt, 1024)
        if _anthropic_key():
            return await _claude("", prompt, 1024)
    except Exception as exc:
        log.warning("summary_generation_failed", error=str(exc))
    return (
        f"## Summary\nScan complete for {scan_stats['target_name']}. "
        f"{scan_stats['total_subdomains']} subdomains discovered. AI summary unavailable."
    )


async def generate_full_report(target, findings: list, assets: list) -> str:
    if not _anthropic_key():
        return _plaintext_report(target, findings, assets)
    findings_text = "\n".join(
        f"- [{finding.severity.upper()}] {finding.title} - {finding.asset_value}"
        for finding in findings[:50]
    )
    system = "You are a senior security researcher writing an attack surface assessment."
    user = (
        f"Target: {target.name}\nAssets: {target.asset_count} total, {target.alive_count} alive\n"
        f"Findings:\n{findings_text}\nFormat as Markdown under 1500 words."
    )
    try:
        return await _claude(system, user, 4096)
    except Exception as exc:
        log.error("full_report_failed", error=str(exc))
        return _plaintext_report(target, findings, assets)


def _plaintext_report(target, findings: list, assets: list) -> str:
    high = [finding for finding in findings if finding.severity in ("critical", "high")]
    lines = [
        f"# Attack Surface Report: {target.name}",
        f"",
        f"Assets: {target.asset_count} total, {target.alive_count} alive",
        f"Findings: {len(findings)} ({len(high)} high/critical)",
        "",
        "## High Priority Findings",
    ]
    lines.extend(f"- [{finding.severity.upper()}] {finding.title} - {finding.asset_value}" for finding in high[:20])
    lines.append("\n*AI report generation unavailable. Set ANTHROPIC_API_KEY for full report.*")
    return "\n".join(lines)
