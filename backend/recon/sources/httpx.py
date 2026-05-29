from __future__ import annotations

import asyncio
import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import structlog

from recon.fingerprints import normalize_dns_name
from recon.normalizer import parse_jsonl_lines

log = structlog.get_logger()

DEFAULT_BATCH_TIMEOUT_SECONDS = 180
DEFAULT_RETRIES = 1
DEFAULT_HTTPX_TIMEOUT_SECONDS = 10
DEFAULT_RATE_LIMIT = 100
DEFAULT_THREADS = 100


@dataclass(slots=True)
class HTTPProbe:
    host: str
    url: str = ""
    scheme: str = ""
    status_code: int | None = None
    title: str = ""
    server: str = ""
    technologies: list[str] = field(default_factory=list)
    redirect_chain: list[str] = field(default_factory=list)
    final_url: str = ""
    response_hash: str = ""
    screenshot: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def alive(self) -> bool:
        return self.status_code is not None and self.status_code > 0

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class HTTPXRunResult:
    probes: list[HTTPProbe] = field(default_factory=list)
    raw_output: str = ""
    stderr: str = ""
    ok: bool = True
    timed_out: bool = False
    error: str = ""
    returncode: int | None = None
    attempts: int = 0
    duration_ms: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            **asdict(self),
            "probes": [probe.as_dict() for probe in self.probes],
        }


def _artifact_file(artifacts_dir: str, batch_index: int) -> Path:
    return Path(artifacts_dir) / f"httpx_batch_{batch_index:04d}.jsonl"


def _write_artifact(path: Path, content: str) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    except Exception as exc:
        log.warning(
            "httpx_artifact_write_failed",
            path=str(path),
            error=str(exc),
            error_type=type(exc).__name__,
        )


def _as_int(value: Any) -> int | None:
    try:
        if value is None or value == "":
            return None
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    return []


def _host_from_record(record: dict[str, Any]) -> str:
    for key in ("input", "host", "hostname"):
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            candidate = value.strip()
            if "://" in candidate:
                candidate = urlparse(candidate).hostname or ""
            return normalize_dns_name(candidate.split("/")[0])

    url = str(record.get("url") or "").strip()
    return normalize_dns_name(urlparse(url).hostname or "")


def _extract_redirect_chain(record: dict[str, Any]) -> list[str]:
    chain: list[str] = []
    for key in ("chain", "chains", "redirects"):
        value = record.get(key)
        if isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    url = str(item.get("url") or item.get("location") or "").strip()
                else:
                    url = str(item).strip()
                if url:
                    chain.append(url)

    location = str(record.get("location") or "").strip()
    if location:
        chain.append(location)

    seen: set[str] = set()
    deduped: list[str] = []
    for url in chain:
        if url in seen:
            continue
        seen.add(url)
        deduped.append(url)
    return deduped


def _extract_hash(record: dict[str, Any]) -> str:
    hash_value = record.get("hash")
    if isinstance(hash_value, dict):
        for key in ("body_sha256", "body-md5", "sha256", "md5"):
            value = str(hash_value.get(key) or "").strip()
            if value:
                return value[:64]

    body = str(record.get("body") or record.get("response-body") or "")
    if body:
        return hashlib.sha256(body[:8192].encode()).hexdigest()
    return ""


def normalize_httpx_record(record: dict[str, Any]) -> HTTPProbe | None:
    host = _host_from_record(record)
    if not host:
        return None

    url = str(record.get("url") or "").strip()
    parsed = urlparse(url) if url else None
    scheme = str(record.get("scheme") or (parsed.scheme if parsed else "") or "").lower()
    status_code = _as_int(record.get("status-code") or record.get("status_code"))
    technologies = _as_list(record.get("tech") or record.get("technologies"))
    redirect_chain = _extract_redirect_chain(record)
    final_url = redirect_chain[-1] if redirect_chain else url

    return HTTPProbe(
        host=host,
        url=url,
        scheme=scheme,
        status_code=status_code,
        title=str(record.get("title") or "").strip()[:500],
        server=str(
            record.get("webserver")
            or record.get("web-server")
            or record.get("server")
            or ""
        ).strip()[:255],
        technologies=sorted(set(technologies)),
        redirect_chain=redirect_chain,
        final_url=final_url,
        response_hash=_extract_hash(record),
        screenshot={
            "prepared": bool(url),
            "url": final_url or url,
            "status": "pending",
            "artifact_key": f"screenshots/{host}.png",
        },
        raw=record,
    )


async def run_httpx_batch(
    hosts: list[str],
    artifacts_dir: str,
    *,
    batch_index: int = 1,
    timeout_seconds: int = DEFAULT_BATCH_TIMEOUT_SECONDS,
    retries: int = DEFAULT_RETRIES,
) -> HTTPXRunResult:
    started = time.perf_counter()
    normalized_hosts = sorted({normalize_dns_name(host) for host in hosts if host})
    if not normalized_hosts:
        return HTTPXRunResult(duration_ms=0)

    input_data = ("\n".join(normalized_hosts) + "\n").encode()
    last = HTTPXRunResult(ok=False)

    for attempt in range(1, retries + 2):
        cmd = [
            "httpx",
            "-json",
            "-silent",
            "-title",
            "-status-code",
            "-tech-detect",
            "-web-server",
            "-follow-redirects",
            "-max-redirects",
            "5",
            "-location",
            "-timeout",
            str(DEFAULT_HTTPX_TIMEOUT_SECONDS),
            "-retries",
            "1",
            "-rate-limit",
            str(DEFAULT_RATE_LIMIT),
            "-threads",
            str(DEFAULT_THREADS),
            "-no-color",
        ]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError:
            last = HTTPXRunResult(
                ok=False,
                error="httpx binary not found",
                attempts=attempt,
            )
            break
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(input=input_data),
                timeout=timeout_seconds,
            )
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            last = HTTPXRunResult(
                ok=False,
                timed_out=True,
                error=f"httpx timed out after {timeout_seconds}s",
                returncode=proc.returncode,
                attempts=attempt,
            )
            if attempt <= retries:
                await asyncio.sleep(0.25 * attempt)
                continue
            break

        raw = stdout.decode(errors="replace")
        stderr_text = stderr.decode(errors="replace")
        probes = [
            probe
            for record in parse_jsonl_lines(raw, source="httpx")
            if (probe := normalize_httpx_record(record)) is not None
        ]
        last = HTTPXRunResult(
            probes=probes,
            raw_output=raw,
            stderr=stderr_text,
            ok=proc.returncode in (0, None) or bool(probes),
            returncode=proc.returncode,
            attempts=attempt,
        )
        if last.ok:
            break
        if attempt <= retries:
            await asyncio.sleep(0.25 * attempt)

    last.duration_ms = int((time.perf_counter() - started) * 1000)
    _write_artifact(_artifact_file(artifacts_dir, batch_index), last.raw_output)
    if last.stderr:
        _write_artifact(
            _artifact_file(artifacts_dir, batch_index).with_suffix(".stderr.txt"),
            last.stderr[:10000],
        )
    return last


def probes_to_jsonl(probes: list[HTTPProbe]) -> str:
    return "\n".join(json.dumps(probe.as_dict(), sort_keys=True) for probe in probes)
