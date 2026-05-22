# RECONAI — IMPLEMENTATION GAPS (PATCH SET 3)
# Remaining pieces coding agents need to not invent from scratch.
# Covers: intelligence/ai.py, frontend/api.ts, App.tsx,
#         cloud_detect.py, subfinder.py complete, entrypoint.sh

---

## GAP 10 — intelligence/ai.py (complete implementation)

LLM_GUIDE.md has prompts as constants. This is the actual Python.

```python
# intelligence/ai.py

import asyncio
import httpx
import json
import time
import os
import structlog
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type

log = structlog.get_logger()

ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"
GEMINI_URL    = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"

_semaphore = asyncio.Semaphore(5)


def _anthropic_key() -> str:
    return os.environ.get("ANTHROPIC_API_KEY", "")

def _gemini_key() -> str:
    return os.environ.get("GEMINI_API_KEY", "")

def _has_claude() -> bool:
    return bool(_anthropic_key())

def _has_gemini() -> bool:
    return bool(_gemini_key())


@retry(
    stop=stop_after_attempt(3),
    wait=wait_exponential(min=2, max=30),
    retry=retry_if_exception_type((httpx.HTTPStatusError, httpx.TimeoutException)),
)
async def _claude(system: str, user: str, max_tokens: int = 2048) -> str:
    async with _semaphore:
        t0 = time.monotonic()
        async with httpx.AsyncClient(timeout=60) as client:
            r = await client.post(
                ANTHROPIC_URL,
                headers={
                    "x-api-key":            _anthropic_key(),
                    "anthropic-version":    "2023-06-01",
                    "content-type":         "application/json",
                },
                json={
                    "model":      "claude-sonnet-4-20250514",
                    "max_tokens": max_tokens,
                    "system":     system,
                    "messages":   [{"role": "user", "content": user}],
                },
            )
            r.raise_for_status()
            text = r.json()["content"][0]["text"]
            log.info("llm_call", model="claude", duration_ms=int((time.monotonic()-t0)*1000),
                     input_chars=len(system)+len(user), output_chars=len(text))
            return text


@retry(
    stop=stop_after_attempt(3),
    wait=wait_exponential(min=2, max=30),
    retry=retry_if_exception_type((httpx.HTTPStatusError, httpx.TimeoutException)),
)
async def _gemini(prompt: str, max_tokens: int = 2048) -> str:
    async with _semaphore:
        t0 = time.monotonic()
        url = GEMINI_URL.format(model="gemini-2.0-flash")
        async with httpx.AsyncClient(timeout=60) as client:
            r = await client.post(
                url,
                params={"key": _gemini_key()},
                json={
                    "contents":       [{"parts": [{"text": prompt}]}],
                    "generationConfig": {"maxOutputTokens": max_tokens, "temperature": 0.1},
                },
            )
            r.raise_for_status()
            candidates = r.json().get("candidates", [])
            if not candidates:
                raise ValueError("Gemini returned no candidates")
            text = candidates[0]["content"]["parts"][0]["text"]
            log.info("llm_call", model="gemini-flash", duration_ms=int((time.monotonic()-t0)*1000),
                     input_chars=len(prompt), output_chars=len(text))
            return text


def _parse(raw: str, context: str = "") -> dict | list | None:
    """Strip markdown fences, parse JSON. Returns None on failure."""
    text = raw.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        end   = next((i for i in range(len(lines)-1, 0, -1) if lines[i].strip() == "```"), len(lines))
        text  = "\n".join(lines[1:end]).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        for s, e in [("[", "]"), ("{", "}")]:
            i, j = text.find(s), text.rfind(e)
            if i != -1 and j > i:
                try:
                    return json.loads(text[i:j+1])
                except json.JSONDecodeError:
                    continue
    log.warning("llm_parse_failed", context=context, raw_preview=raw[:120])
    return None


# ── Public functions ───────────────────────────────────────────────────────

async def prioritize_findings_batch(findings: list, target_name: str) -> list[dict]:
    """
    Score up to 30 findings for bug bounty value.
    Uses Gemini Flash if available (cheap), else Claude.
    Returns list of {id, priority_score, bounty_likelihood, reasoning, suggested_action}.
    Raises on total failure — caller handles per-batch errors.
    """
    payload = json.dumps([
        {
            "id":             f.id,
            "type":           f.finding_type,
            "title":          f.title,
            "asset":          f.asset_value,
            "severity":       f.severity,
            "confidence":     f.confidence,
            "tags":           getattr(f, "tags", []) or [],
            "is_new":         f.is_new,
        }
        for f in findings[:30]
    ], indent=2)

    system = (
        "You are an experienced bug bounty hunter scoring recon findings.\n"
        "Score each on potential to result in a valid paid report.\n"
        "80-100: near-certain bounty. 60-79: strong candidate. "
        "40-59: worth investigating. 20-39: low potential. 0-19: noise.\n"
        "Respond ONLY in valid JSON. No preamble. No markdown fences."
    )
    user = (
        f"Score these {len(findings)} findings from {target_name}.\n\n"
        f"Findings:\n{payload}\n\n"
        f"Respond as JSON array with exactly {len(findings)} objects:\n"
        '[{"id":"...","priority_score":0-100,"bounty_likelihood":"low|medium|high|very_high",'
        '"reasoning":"one sentence","suggested_action":"specific verification step"}]'
    )

    if _has_gemini():
        raw = await _gemini(f"{system}\n\n{user}")
    elif _has_claude():
        raw = await _claude(system, user)
    else:
        raise RuntimeError("No LLM configured")

    parsed = _parse(raw, context="prioritize_batch")
    if not parsed or not isinstance(parsed, list):
        raise ValueError(f"Unexpected response shape: {raw[:200]}")
    return parsed


async def explain_takeover(asset, finding) -> dict | None:
    """
    Explain a takeover candidate finding.
    Uses Claude (quality matters). Returns None if no Claude key.
    """
    if not _has_claude():
        return None

    system = (
        "You are a senior bug bounty hunter specializing in subdomain takeovers.\n"
        "Explain findings clearly. Reference actual CNAME values and fingerprint evidence.\n"
        "NEVER suggest claiming domains or registering services.\n"
        "Only describe passive verification steps.\n"
        "Respond ONLY in valid JSON."
    )
    user = (
        f"Subdomain: {asset.value}\n"
        f"CNAME: {asset.cname}\n"
        f"CNAME chain: {' → '.join(asset.cname_chain or [asset.cname])}\n"
        f"Service: {asset.takeover_service}\n"
        f"Confidence: {asset.takeover_confidence}\n"
        f"Evidence: {finding.evidence}\n\n"
        'Respond as JSON:\n'
        '{"explanation":"2-3 sentences on why CNAME is dangling",'
        '"why_interesting":"one sentence on security significance",'
        '"verification_steps":["step1","step2","step3"],'
        '"false_positive_indicators":["indicator1"]}'
    )

    try:
        raw    = await _claude(system, user, max_tokens=1024)
        parsed = _parse(raw, context="explain_takeover")
        return parsed if isinstance(parsed, dict) else None
    except Exception as e:
        log.warning("explain_takeover_failed", asset=asset.value, error=str(e))
        return None


async def generate_scan_summary(scan_stats: dict) -> str:
    """
    Generate markdown summary for a completed scan.
    Uses Gemini Flash if available, else Claude.
    Returns plain string (markdown). Falls back to minimal string on failure.
    """
    prompt = (
        "You are a security analyst writing a recon scan summary for a bug bounty hunter.\n"
        "Be concise. Focus on actionable findings. Format as clean Markdown. Under 400 words.\n\n"
        f"Target: {scan_stats['target_name']} ({scan_stats['root_domains']})\n"
        f"Duration: {scan_stats['duration']}\n"
        f"Subdomains: {scan_stats['total_subdomains']} total, "
        f"{scan_stats['alive_count']} alive, {scan_stats['new_count']} new\n"
        f"Takeover candidates: {scan_stats['takeover_count']}\n"
        f"High/critical findings: {scan_stats['high_finding_count']}\n\n"
        f"Top findings:\n{scan_stats['top_findings']}\n\n"
        f"Notable new assets:\n{scan_stats['new_assets']}\n\n"
        "Write:\n## Summary\n<two sentences>\n\n"
        "## Investigate Immediately\n<3-5 numbered items with specific subdomains>\n\n"
        "## Notable Changes\n<skip if first scan>\n\n"
        "## Suggested Next Steps\n<2-3 actions>"
    )

    try:
        if _has_gemini():
            return await _gemini(prompt, max_tokens=1024)
        elif _has_claude():
            return await _claude("", prompt, max_tokens=1024)
        else:
            return (
                f"## Summary\nScan complete for {scan_stats['target_name']}. "
                f"{scan_stats['total_subdomains']} subdomains, "
                f"{scan_stats['takeover_count']} takeover candidates. "
                f"AI summary unavailable — configure ANTHROPIC_API_KEY or GEMINI_API_KEY."
            )
    except Exception as e:
        log.warning("summary_generation_failed", error=str(e))
        return f"Scan complete. {scan_stats['total_subdomains']} subdomains discovered. AI summary failed."


async def generate_full_report(target, findings: list, assets: list) -> str:
    """
    Full attack surface report. Claude only — quality matters.
    Falls back to structured plaintext if Claude unavailable.
    """
    if not _has_claude():
        return _plaintext_report(target, findings, assets)

    from collections import Counter
    tech_dist = Counter(t for a in assets for t in (a.technologies or []))
    cloud_dist = Counter(a.cloud_provider for a in assets if a.cloud_provider)

    critical_high = [f for f in findings if f.severity in ("critical", "high")]
    takeovers     = [f for f in findings if f.finding_type == "takeover_candidate"]

    findings_text = "\n".join(
        f"- [{f.severity.upper()}] {f.title} — {f.asset_value} "
        f"(score: {f.ai_priority_score or 'unscored'})"
        for f in findings[:50]
    )

    system = (
        "You are a senior security researcher writing an attack surface assessment.\n"
        "Reference specific subdomains and evidence. No generic boilerplate.\n"
        "Format as clean Markdown. Under 1500 words."
    )
    user = (
        f"Target: {target.name} | Domains: {', '.join(target.root_domains)}\n"
        f"Assets: {target.asset_count} total, {target.alive_count} alive\n"
        f"Findings: {len(findings)} ({len(critical_high)} critical/high, {len(takeovers)} takeovers)\n"
        f"Cloud: {dict(cloud_dist.most_common(5))}\n"
        f"Top tech: {dict(tech_dist.most_common(8))}\n\n"
        f"Findings (top 50):\n{findings_text}\n\n"
        "Sections: # Attack Surface Assessment: {name}\n"
        "## Executive Summary\n## Asset Inventory\n## Findings\n"
        "### Critical & High\n### Medium\n### Low & Informational\n"
        "## Takeover Candidates (table: Subdomain | Service | Confidence | Status)\n"
        "## Recommendations"
    ).format(name=target.name)

    try:
        return await _claude(system, user, max_tokens=4096)
    except Exception as e:
        log.error("full_report_failed", error=str(e))
        return _plaintext_report(target, findings, assets)


def _plaintext_report(target, findings: list, assets: list) -> str:
    """Minimal report when AI unavailable."""
    takeovers = [f for f in findings if f.finding_type == "takeover_candidate"]
    high      = [f for f in findings if f.severity in ("critical", "high")]
    lines = [
        f"# Attack Surface Report: {target.name}",
        f"\nAssets: {target.asset_count} total, {target.alive_count} alive",
        f"Findings: {len(findings)} ({len(high)} high/critical)",
        f"Takeover candidates: {len(takeovers)}",
        "\n## High Priority Findings",
    ]
    for f in high[:20]:
        lines.append(f"- [{f.severity.upper()}] {f.title} — {f.asset_value}")
    if takeovers:
        lines.append("\n## Takeover Candidates")
        lines.append("| Subdomain | Service | Confidence |")
        lines.append("|-----------|---------|------------|")
        for f in takeovers:
            a_val = f.asset_value
            svc   = (f.evidence or {}).get("service", "unknown") if isinstance(f.evidence, dict) else "unknown"
            conf  = (f.evidence or {}).get("confidence", "-")    if isinstance(f.evidence, dict) else "-"
            lines.append(f"| {a_val} | {svc} | {conf} |")
    lines.append("\n*AI report generation unavailable. Set ANTHROPIC_API_KEY for full report.*")
    return "\n".join(lines)
```

---

## GAP 11 — recon/cloud_detect.py (actual implementation)

```python
# recon/cloud_detect.py

import ipaddress

# CNAME patterns → cloud provider
_CNAME_MAP = [
    (["amazonaws.com", "aws.amazon.com", "cloudfront.net",
      "elasticbeanstalk.com", "elb.amazonaws.com",
      "s3.amazonaws.com", "s3-website"],               "aws"),
    (["googleusercontent.com", "storage.googleapis.com",
      "run.app", "appspot.com", "cloudfunctions.net",
      "googleapis.com"],                                "gcp"),
    (["azurewebsites.net", "blob.core.windows.net",
      "cloudapp.net", "trafficmanager.net",
      "azure-api.net", "windows.net"],                 "azure"),
    (["cloudflare.com", "cloudflare.net",
      "pages.dev", "workers.dev"],                     "cloudflare"),
    (["fastly.net", "fastlylb.net"],                   "fastly"),
    (["akamai.net", "akamaized.net", "edgekey.net",
      "edgesuite.net"],                                 "akamai"),
    (["herokudns.com", "herokuapp.com"],               "heroku"),
    (["netlify.com", "netlify.app"],                   "netlify"),
    (["vercel.app", "vercel-dns.com", "now.sh"],       "vercel"),
    (["github.io"],                                    "github"),
    (["pantheonsite.io"],                              "pantheon"),
    (["shopify.com", "myshopify.com"],                 "shopify"),
]

# IP ranges → cloud provider (rough heuristic — CNAME is more reliable)
_IP_PREFIXES = {
    "aws":   ["52.", "54.", "34.", "3.", "18.", "13.", "35.", "44.", "52.", "99.", "107.", "184."],
    "gcp":   ["34.64.", "34.80.", "34.96.", "34.102.", "34.116.", "35.186.", "35.224."],
    "azure": ["20.", "40.", "104.", "137.", "138.", "168.63.", "191."],
}


def detect_cloud_provider(
    a_records: list[str],
    cname: str,
    subdomain: str = "",
) -> str:
    """
    Infer cloud provider from CNAME (preferred) then A records.
    Returns provider string or empty string.
    CNAME-based detection is more reliable than IP-based.
    """
    cname_lower = (cname or "").lower()
    sub_lower   = (subdomain or "").lower()

    for patterns, provider in _CNAME_MAP:
        for p in patterns:
            if p in cname_lower or p in sub_lower:
                return provider

    # IP-based fallback — less reliable
    for ip in (a_records or []):
        for provider, prefixes in _IP_PREFIXES.items():
            if any(ip.startswith(pfx) for pfx in prefixes):
                return provider

    return ""
```

---

## GAP 12 — recon/sources/subfinder.py (complete with config writing)

```python
# recon/sources/subfinder.py

import asyncio
import os
import yaml
import structlog
from pathlib import Path

log = structlog.get_logger()

PROVIDER_CONFIG_PATH = Path.home() / ".config" / "subfinder" / "provider-config.yaml"


def write_provider_config() -> int:
    """
    Write subfinder provider-config.yaml from environment variables.
    Called once at worker startup (from entrypoint.sh OR from Python startup).
    Returns count of providers written.
    
    This activates SecurityTrails, Censys, VirusTotal, Shodan, etc.
    inside subfinder without needing separate API integrations.
    """
    providers = {}

    key_map = {
        "virustotal":     ("VIRUSTOTAL_API_KEY",     lambda k: [k]),
        "securitytrails": ("SECURITYTRAILS_API_KEY",  lambda k: [k]),
        "urlscan":        ("URLSCAN_API_KEY",         lambda k: [k]),
        "github":         ("GITHUB_TOKEN",            lambda k: [k]),
        "shodan":         ("SHODAN_KEY",              lambda k: [k]),
        "chaos":          ("CHAOS_API_KEY",           lambda k: [k]),
    }

    for provider, (env_key, fmt) in key_map.items():
        val = os.environ.get(env_key, "").strip()
        if val:
            providers[provider] = fmt(val)

    # Censys uses id:secret format
    censys_id     = os.environ.get("CENSYS_API_ID", "").strip()
    censys_secret = os.environ.get("CENSYS_API_SECRET", "").strip()
    if censys_id and censys_secret:
        providers["censys"] = [f"{censys_id}:{censys_secret}"]

    if not providers:
        log.info("subfinder_no_api_keys", message="Running subfinder with built-in passive sources only")
        return 0

    PROVIDER_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(PROVIDER_CONFIG_PATH, "w") as f:
        yaml.dump(providers, f, default_flow_style=False)

    log.info("subfinder_provider_config_written",
        providers=list(providers.keys()),
        path=str(PROVIDER_CONFIG_PATH),
    )
    return len(providers)


async def run_subfinder(domain: str, artifacts_dir: str) -> list[str]:
    """
    Run subfinder binary. Provider config must already be written.
    Returns list of discovered subdomains.
    """
    output_file = os.path.join(artifacts_dir, "subfinder.txt")
    os.makedirs(artifacts_dir, exist_ok=True)

    cmd = [
        "subfinder",
        "-d", domain,
        "-all",              # use all configured sources
        "-silent",
        "-o", output_file,
        "-timeout", "30",
        "-t", "10",
    ]

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=300)

    # Read from output file (more reliable for large outputs)
    try:
        with open(output_file) as f:
            lines = [l.strip() for l in f.read().splitlines() if l.strip()]
    except FileNotFoundError:
        lines = [l.strip() for l in stdout.decode().splitlines() if l.strip()]

    if stderr:
        err = stderr.decode().strip()
        if err and "WARN" not in err and "INFO" not in err:
            log.debug("subfinder_stderr", domain=domain, stderr=err[:200])

    return lines
```

---

## GAP 13 — recon/sources/assetfinder.py

```python
# recon/sources/assetfinder.py

import asyncio
import os

async def run_assetfinder(domain: str, artifacts_dir: str) -> list[str]:
    os.makedirs(artifacts_dir, exist_ok=True)
    proc = await asyncio.create_subprocess_exec(
        "assetfinder", "--subs-only", domain,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
    lines = [l.strip() for l in stdout.decode().splitlines() if l.strip()]

    output_file = os.path.join(artifacts_dir, "assetfinder.txt")
    try:
        with open(output_file, "w") as f:
            f.write("\n".join(lines))
    except Exception:
        pass

    return lines
```

---

## GAP 14 — frontend/src/api.ts

```typescript
// frontend/src/api.ts

import axios from "axios"

const BASE = import.meta.env.VITE_API_URL ?? "http://localhost:8000"

export const api = axios.create({
  baseURL: BASE,
  headers: { "Content-Type": "application/json" },
})

// Typed wrappers — keeps components clean

export const targetsApi = {
  list:   ()              => api.get("/api/v1/targets").then(r => r.data),
  create: (body: object)  => api.post("/api/v1/targets", body).then(r => r.data),
  get:    (id: number)    => api.get(`/api/v1/targets/${id}`).then(r => r.data),
  update: (id: number, body: object) => api.patch(`/api/v1/targets/${id}`, body).then(r => r.data),
  delete: (id: number)    => api.delete(`/api/v1/targets/${id}`),
}

export const scansApi = {
  trigger: (targetId: number) => api.post(`/api/v1/targets/${targetId}/scan`).then(r => r.data),
  list:    (targetId: number) => api.get(`/api/v1/targets/${targetId}/scans`).then(r => r.data),
  get:     (id: number)       => api.get(`/api/v1/scans/${id}`).then(r => r.data),
  cancel:  (id: number)       => api.delete(`/api/v1/scans/${id}`).then(r => r.data),
  sseUrl:  (id: number)       => `${BASE}/api/v1/scans/${id}/stream`,
}

export const assetsApi = {
  list: (targetId: number, params: Record<string, unknown> = {}) =>
    api.get(`/api/v1/targets/${targetId}/assets`, { params }).then(r => r.data),
  get:    (id: number)    => api.get(`/api/v1/assets/${id}`).then(r => r.data),
  update: (id: number, body: object) => api.patch(`/api/v1/assets/${id}`, body).then(r => r.data),
}

export const findingsApi = {
  list: (targetId: number, params: Record<string, unknown> = {}) =>
    api.get(`/api/v1/targets/${targetId}/findings`, { params }).then(r => r.data),
  get:    (id: number)    => api.get(`/api/v1/findings/${id}`).then(r => r.data),
  update: (id: number, body: object) => api.patch(`/api/v1/findings/${id}`, body).then(r => r.data),
}

export const changesApi = {
  list: (targetId: number, params: Record<string, unknown> = {}) =>
    api.get(`/api/v1/targets/${targetId}/changes`, { params }).then(r => r.data),
}

export const reportApi = {
  generate: (targetId: number) => api.post(`/api/v1/targets/${targetId}/report`).then(r => r.data),
  get:      (targetId: number) => api.get(`/api/v1/targets/${targetId}/report`).then(r => r.data),
}

export const healthApi = {
  get: () => api.get("/api/v1/health").then(r => r.data),
}
```

---

## GAP 15 — frontend/src/App.tsx

```typescript
// frontend/src/App.tsx

import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { BrowserRouter, Routes, Route, NavLink } from "react-router-dom"
import { Dashboard }    from "./pages/Dashboard"
import { TargetDetail } from "./pages/TargetDetail"
import { HealthPage }   from "./pages/HealthPage"

const queryClient = new QueryClient({
  defaultOptions: {
    queries: { staleTime: 30_000, retry: 1 },
  },
})

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <div className="min-h-screen bg-[#0d1117] text-gray-100 font-mono">
          <nav className="border-b border-gray-800 px-6 py-3 flex items-center gap-6 text-sm">
            <span className="text-green-400 font-bold text-base">ReconAI</span>
            <NavLink
              to="/"
              className={({ isActive }) =>
                isActive ? "text-white" : "text-gray-400 hover:text-gray-200"
              }
            >
              Targets
            </NavLink>
            <NavLink
              to="/health"
              className={({ isActive }) =>
                isActive ? "text-white" : "text-gray-400 hover:text-gray-200"
              }
            >
              System
            </NavLink>
          </nav>

          <main>
            <Routes>
              <Route path="/"           element={<Dashboard />} />
              <Route path="/targets/:id" element={<TargetDetail />} />
              <Route path="/health"     element={<HealthPage />} />
            </Routes>
          </main>
        </div>
      </BrowserRouter>
    </QueryClientProvider>
  )
}
```

---

## GAP 16 — entrypoint.sh (final version)

Replaces the partial version in IMPL_DETAILS.md.

```bash
#!/bin/bash
# backend/entrypoint.sh
# Runs before python worker.py in the worker container.
# API container uses Dockerfile.api (no tools) — this only runs for workers.
set -e

echo "[entrypoint] Writing subfinder provider config..."
python3 -c "
from recon.sources.subfinder import write_provider_config
count = write_provider_config()
print(f'[entrypoint] {count} API provider(s) configured for subfinder')
"

echo "[entrypoint] Checking fingerprints..."
FINGERPRINTS="/app/data/fingerprints.json"
if [ ! -f "$FINGERPRINTS" ] || [ ! -s "$FINGERPRINTS" ]; then
    echo "[entrypoint] Downloading takeover fingerprints..."
    curl -fsSL -o "$FINGERPRINTS" \
        "https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json" \
        || echo "[entrypoint] WARNING: fingerprint download failed — takeover detection degraded"
fi

echo "[entrypoint] Starting ARQ worker..."
exec python3 worker.py
```

**Dockerfile worker CMD:**
```dockerfile
# Replace CMD in worker Dockerfile with:
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
CMD ["/entrypoint.sh"]
```

**Dockerfile.api (separate, simpler — no tools):**
```dockerfile
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--reload"]
```

**docker-compose.yml — distinguish api vs worker image:**
```yaml
services:
  api:
    build:
      context: ./backend
      dockerfile: Dockerfile.api   # ← no Go tools, fast build
    ...

  worker:
    build:
      context: ./backend
      dockerfile: Dockerfile       # ← Ubuntu + Go tools, slow build
    command: /entrypoint.sh
    ...
```

---

## GAP 17 — requirements.txt (psycopg2 addition from Patch 11)

```
# backend/requirements.txt — add these two lines:
psycopg2-binary==2.9.9    # Alembic sync migrations only
aiofiles==23.2.1          # async file writes (optional but cleaner)
```

---

## SUMMARY

| Gap | File | What it provides |
|-----|------|-----------------|
| 10 | intelligence/ai.py        | All 4 LLM functions implemented |
| 11 | recon/cloud_detect.py     | CNAME + IP → provider mapping |
| 12 | recon/sources/subfinder.py | Config writing + binary runner |
| 13 | recon/sources/assetfinder.py | Simple subprocess runner |
| 14 | frontend/src/api.ts       | Typed axios client for all endpoints |
| 15 | frontend/src/App.tsx      | Router + nav shell |
| 16 | backend/entrypoint.sh     | Worker startup (calls Python config writer) |
| 17 | requirements.txt          | psycopg2 for Alembic |

After these patches, every file in the build checklist has a concrete implementation spec.
No remaining "TBD" sections that would force agents to invent behavior.
