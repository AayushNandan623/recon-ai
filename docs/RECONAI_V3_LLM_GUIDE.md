# RECONAI — LLM INTEGRATION GUIDE (V3)
# Read this only when implementing intelligence/ai.py and recon/phases/ai.py
# Philosophy: direct API calls, structured prompts, no frameworks, cost-conscious

---

## MODEL STRATEGY

### Primary: Claude Sonnet (Anthropic)
```
Model:    claude-sonnet-4-20250514
Auth:     ANTHROPIC_API_KEY from environment (Docker Compose .env file)
Use for:  takeover explanations, report generation, complex correlation
Why:      Best JSON reliability, best reasoning about security context
Cost:     ~$3/MTok input, ~$15/MTok output
```

### Secondary: Gemini Flash (Google AI Studio — NOT Vertex)
```
Model:    gemini-2.0-flash
Auth:     GEMINI_API_KEY from environment
Use for:  bulk finding prioritization, scan summaries (high volume, low cost)
Why:      10–20x cheaper than Claude for formulaic scoring tasks
Cost:     ~$0.075/MTok input, ~$0.30/MTok output
Note:     Use Google AI Studio API key (ai.google.dev) — not Vertex AI.
          Vertex requires GCP project setup. AI Studio is just an API key.
          Switch to Vertex IAM auth later if deploying to GCP.
```

### Decision logic (in code)
```python
# intelligence/ai.py — at the top

def _pick_model(task: str) -> str:
    """
    Route tasks to appropriate model.
    Gemini Flash for high-volume cheap tasks.
    Claude for quality-sensitive tasks.
    """
    gemini_tasks = {"prioritize_batch", "tag_explain", "scan_summary"}
    claude_tasks  = {"explain_takeover", "generate_report", "correlate_findings"}
    
    if task in gemini_tasks and settings.gemini_api_key:
        return "gemini"
    if settings.anthropic_api_key:
        return "claude"
    if settings.gemini_api_key:
        return "gemini"
    raise RuntimeError("No LLM API key configured. Set ANTHROPIC_API_KEY or GEMINI_API_KEY.")
```

---

## ALL LLM CALLS — ONE FILE, NO FRAMEWORK

All AI calls live in `backend/intelligence/ai.py`.
No LangChain. No LangGraph. No wrappers. Just httpx.

```python
# intelligence/ai.py — complete implementation spec
# The coding agent implements this file. Every function defined here
# is the complete spec for what that function does.

import httpx
import json
import asyncio
import structlog
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type

from config import settings

log = structlog.get_logger()

ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"
GEMINI_URL    = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"

# Semaphore: max 5 concurrent LLM calls at once (rate limit protection)
_llm_semaphore = asyncio.Semaphore(5)


# ── Core callers ──────────────────────────────────────────────────────────

@retry(
    stop=stop_after_attempt(3),
    wait=wait_exponential(multiplier=1, min=2, max=30),
    retry=retry_if_exception_type((httpx.HTTPStatusError, httpx.TimeoutException)),
)
async def _call_claude(system: str, user: str, max_tokens: int = 2048) -> str:
    """
    Direct call to Anthropic API.
    Returns raw text response.
    Retries 3x on HTTP errors or timeouts.
    """
    async with _llm_semaphore:
        async with httpx.AsyncClient(timeout=60) as client:
            r = await client.post(
                ANTHROPIC_URL,
                headers={
                    "x-api-key": settings.anthropic_api_key,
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
            r.raise_for_status()
            return r.json()["content"][0]["text"]


@retry(
    stop=stop_after_attempt(3),
    wait=wait_exponential(multiplier=1, min=2, max=30),
    retry=retry_if_exception_type((httpx.HTTPStatusError, httpx.TimeoutException)),
)
async def _call_gemini(prompt: str, max_tokens: int = 2048) -> str:
    """
    Direct call to Google AI Studio Gemini API.
    Uses gemini-2.0-flash for cost efficiency.
    """
    async with _llm_semaphore:
        url = GEMINI_URL.format(model="gemini-2.0-flash")
        async with httpx.AsyncClient(timeout=60) as client:
            r = await client.post(
                url,
                params={"key": settings.gemini_api_key},
                json={
                    "contents": [{"parts": [{"text": prompt}]}],
                    "generationConfig": {
                        "maxOutputTokens": max_tokens,
                        "temperature": 0.1,  # low temp for consistent JSON
                    },
                },
            )
            r.raise_for_status()
            candidates = r.json().get("candidates", [])
            if not candidates:
                raise ValueError("Gemini returned no candidates")
            return candidates[0]["content"]["parts"][0]["text"]


async def _call(
    task: str,
    system_or_prompt: str,
    user: str = "",
    max_tokens: int = 2048,
) -> str:
    """
    Route to correct model based on task type.
    For Gemini: combine system + user into one prompt.
    For Claude: use system + user separately.
    """
    model = _pick_model(task)
    if model == "claude":
        return await _call_claude(system_or_prompt, user, max_tokens)
    else:
        # Gemini doesn't have separate system/user — merge them
        combined = f"{system_or_prompt}\n\n{user}" if user else system_or_prompt
        return await _call_gemini(combined, max_tokens)


def _parse_json(raw: str, context: str = "") -> dict | list | None:
    """
    Parse JSON from LLM response.
    Handles common issues: markdown fences, leading text.
    Returns None on failure (caller decides how to handle).
    """
    # Strip markdown code fences
    text = raw.strip()
    if text.startswith("```"):
        lines = text.split("\n")
        # Remove first line (```json or ```) and last line (```)
        text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
    text = text.strip()
    
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # Try to find JSON array or object in the text
        for start_char, end_char in [("[", "]"), ("{", "}")]:
            start = text.find(start_char)
            end = text.rfind(end_char)
            if start != -1 and end != -1 and end > start:
                try:
                    return json.loads(text[start:end+1])
                except json.JSONDecodeError:
                    continue
        log.warning("llm_json_parse_failed", context=context, raw_length=len(raw))
        return None
```

---

## FUNCTION SPECIFICATIONS

### 1. prioritize_findings_batch
```
Purpose:  Score a batch of findings for bug bounty value (0–100)
Model:    Gemini Flash (cheap, called many times)
Batching: 30 findings per call max
Returns:  list of {id, priority_score, bounty_likelihood, reasoning, suggested_action}

SYSTEM PROMPT:
"""
You are an experienced bug bounty hunter scoring recon findings.
Score each finding on its potential to result in a valid, paid vulnerability report.

Be realistic and conservative:
- 80–100: Near-certain bounty (confirmed takeover, working exploit path)
- 60–79:  High potential (strong candidate, needs quick verification)
- 40–59:  Medium potential (worth investigating, unclear outcome)
- 20–39:  Low potential (informational, unlikely to pay)
- 0–19:   Noise (common tech, expected behavior, no bounty value)

Respond ONLY in valid JSON. No preamble. No markdown fences.
"""

USER PROMPT:
"""
Score these {count} recon findings from a bug bounty assessment of {target_name}.

Findings:
{findings_json}

Respond as a JSON array with exactly {count} objects, one per finding, in the same order:
[
  {
    "id": "<finding id>",
    "priority_score": <integer 0-100>,
    "bounty_likelihood": "<low|medium|high|very_high>",
    "reasoning": "<one concise sentence — why this score>",
    "suggested_action": "<specific next step to VERIFY this finding, not exploit it>"
  }
]
"""

VALIDATION:
  - Response must parse as a JSON array
  - Length must equal input count
  - priority_score must be 0–100 integer
  - If parse fails: log warning, set all scores to 0, continue
```

### 2. explain_takeover_candidate
```
Purpose:  Detailed explanation of a takeover candidate for the hunter
Model:    Claude Sonnet (quality matters — this is the key finding type)
Batching: One call per takeover candidate (there are usually few)
Returns:  {explanation, why_interesting, verification_steps, false_positive_indicators}

SYSTEM PROMPT:
"""
You are a senior bug bounty hunter who specializes in subdomain takeovers.
Explain this finding clearly to another security researcher.

Rules:
- Only describe what was found and how to VERIFY it
- Do NOT suggest claiming the domain, registering services, or taking any action
  beyond read-only HTTP verification
- Do NOT provide exploitation steps beyond confirming the takeover is possible
- Be specific — reference the actual CNAME values and fingerprint evidence
- If confidence is low, say so clearly

Respond ONLY in valid JSON. No preamble.
"""

USER PROMPT:
"""
Explain this subdomain takeover candidate:

Subdomain: {asset_value}
CNAME chain: {cname_chain_formatted}
Identified service: {takeover_service}
Detection confidence: {takeover_confidence}
Fingerprint matched: {fingerprint_pattern}
HTTP status at subdomain: {http_status}
HTTP response body excerpt (first 200 chars): {body_excerpt}

Respond as JSON:
{
  "explanation": "<2-3 sentences on why this CNAME is dangling and what service it points to>",
  "why_interesting": "<one sentence on the security/bounty significance>",
  "verification_steps": [
    "<step 1: specific HTTP request to confirm the fingerprint>",
    "<step 2: what to look for in the response>",
    "<step 3: how to document the finding>"
  ],
  "false_positive_indicators": [
    "<what would indicate this is intentional and not vulnerable>"
  ],
  "similar_reports": "<reference to known takeover type patterns for this service if applicable>"
}
"""
```

### 3. generate_scan_summary
```
Purpose:  Human-readable summary of what a scan found
Model:    Gemini Flash (formulaic, high volume)
Batching: One call per completed scan
Returns:  Markdown string (written to scan_run.ai_summary)

COMBINED PROMPT (system + user merged for Gemini):
"""
You are a security intelligence analyst writing a recon scan summary for a bug bounty hunter.
Be concise. Focus on what is actionable and new. Format as clean Markdown.
Keep total length under 400 words.

Write a summary for this completed recon scan:

Target: {target_name}
Root domains: {root_domains}
Scan duration: {duration_formatted}

Results:
- Total subdomains: {total_subdomains}
- Alive subdomains: {alive_count}
- New this scan: {new_count}
- Gone since last scan: {gone_count}
- Changed assets: {changed_count}
- Takeover candidates: {takeover_count}
- Exposed panels/logins: {panel_count}
- High/critical findings: {high_finding_count}

Top findings (sorted by priority score):
{top_10_findings_formatted}

Notable new assets (highest interest score):
{top_15_new_assets_formatted}

Write these sections exactly:

## Summary
<two sentences maximum>

## Investigate Immediately
<numbered list, 3–5 items, specific subdomains and why>

## Notable Changes
<what changed from last scan — omit this section entirely if this is the first scan>

## Suggested Next Steps
<2–3 specific recon or testing actions>
"""
```

### 4. generate_full_report
```
Purpose:  Complete attack surface report for a target
Model:    Claude Sonnet (this is a deliverable — quality matters)
Batching: One call, called only on explicit user request
Returns:  Markdown string

SYSTEM PROMPT:
"""
You are a senior security researcher writing a professional attack surface assessment.
This report will be used by a bug bounty hunter to guide their testing.

Standards:
- Reference specific subdomains and evidence — no generic boilerplate
- Be direct about what is interesting and why
- Prioritize findings by actual bounty potential, not just severity label
- Distinguish between confirmed and unconfirmed findings
- Keep the report focused on actionable intelligence

Respond in clean Markdown. No JSON.
"""

USER PROMPT:
"""
Write an attack surface assessment report for:

**Target:** {target_name}
**Root Domains:** {root_domains}
**Report Date:** {date}
**Scan History:** {scan_count} scans (first: {first_scan_date}, latest: {last_scan_date})

**Asset Overview:**
- Total subdomains in inventory: {total_assets}
- Currently alive: {alive_count}
- New since previous scan: {new_count}
- Dead (no longer resolving): {dead_count}

**Infrastructure:**
{cloud_distribution_table}

**Technology Distribution (top 10):**
{tech_distribution_formatted}

**All Findings ({total_findings} total):**
{all_findings_detailed}

**Interesting Assets (score ≥ 60):**
{high_score_assets}

Write the report with these sections:
# Attack Surface Assessment: {target_name}
*{date}*

## Executive Summary

## Asset Inventory

## Findings

### Critical & High
### Medium
### Low & Informational

## Takeover Candidates
<markdown table: Subdomain | Service | Confidence | Status>

## Notable Exposed Surfaces
<admin panels, login portals, staging environments>

## Infrastructure Notes

## Recommended Actions

Keep total length under 1500 words. Be specific throughout.
"""
```

---

## BATCHING + RATE LIMITING IMPLEMENTATION

```python
# In recon/phases/ai.py — how to call AI phase in bulk

async def run_ai_phase(scan_run_id: int, target_id: int) -> None:
    """
    AI enrichment phase:
    1. Score all open findings in this scan (in batches)
    2. Explain top takeover candidates individually
    3. Generate scan summary
    """
    async with async_session() as session:
        findings = await get_findings_for_scan(session, scan_run_id)
        
    if not findings:
        log.info("ai_phase_skipped", reason="no_findings", scan_run_id=scan_run_id)
        return

    # Step 1: Batch prioritization
    # Split into chunks of 30, run up to 3 batches concurrently
    chunks = [findings[i:i+30] for i in range(0, min(len(findings), 300), 30)]
    
    # asyncio.gather with semaphore already inside _call
    results = await asyncio.gather(
        *[_prioritize_chunk(chunk, target_name) for chunk in chunks],
        return_exceptions=True,
    )
    
    # Write scores back — skip chunks that errored
    for result in results:
        if isinstance(result, Exception):
            log.error("ai_batch_failed", error=str(result))
            continue
        await write_priority_scores(result)

    # Step 2: Explain takeover candidates (individually — Claude)
    async with async_session() as session:
        takeovers = await get_takeover_findings(session, scan_run_id)
    
    # These are important — run them but don't let one failure stop others
    await asyncio.gather(
        *[_explain_takeover(f) for f in takeovers[:20]],  # cap at 20
        return_exceptions=True,
    )

    # Step 3: Scan summary (single call)
    try:
        await _generate_and_save_summary(scan_run_id, target_id)
    except Exception as e:
        log.error("summary_generation_failed", error=str(e))
        # Non-fatal — scan is still useful without summary


async def _prioritize_chunk(chunk: list, target_name: str) -> list[dict]:
    """
    Calls LLM for one batch of findings.
    Returns parsed priority data or raises on failure.
    """
    findings_json = json.dumps([
        {
            "id": f["id"],
            "type": f["finding_type"],
            "title": f["title"],
            "asset": f["asset_value"],
            "severity": f["severity"],
            "confidence": f["confidence"],
            "tags": f.get("tags", []),
            "is_new": f.get("is_new", False),
            "interest_score": f.get("interest_score", 0),
        }
        for f in chunk
    ], indent=2)
    
    # Import prompts from constants (defined below)
    raw = await _call(
        task="prioritize_batch",
        system_or_prompt=PRIORITIZE_SYSTEM_PROMPT,
        user=PRIORITIZE_USER_PROMPT.format(
            count=len(chunk),
            target_name=target_name,
            findings_json=findings_json,
        ),
        max_tokens=2048,
    )
    
    parsed = _parse_json(raw, context=f"prioritize_chunk_{len(chunk)}")
    if not parsed or not isinstance(parsed, list):
        raise ValueError(f"Failed to parse prioritization response: {raw[:200]}")
    return parsed
```

---

## COST CONTROL GUARDRAILS

```python
# In recon/phases/ai.py — enforced limits

AI_LIMITS = {
    "max_findings_to_score":   300,   # cap batch scoring at 300 findings/scan
    "max_takeovers_to_explain": 20,   # cap individual explanations
    "max_assets_to_explain":    50,   # cap asset explanations
    "min_interest_score_for_ai": 40,  # only send assets with score >= 40
}

# Estimated cost per scan at these limits:
# Batch scoring 300 findings:
#   Input: ~45k tokens (Gemini Flash) → $0.003
#   Output: ~15k tokens               → $0.005
# Explaining 20 takeovers (Claude):
#   Input: ~40k tokens → $0.12
#   Output: ~10k tokens → $0.15
# Scan summary (Gemini Flash):
#   Input: ~3k tokens → $0.0002
#   Output: ~1k tokens → $0.0003
#
# Total per scan: ~$0.28 worst case (20 takeovers)
# Typical scan with 2–3 takeovers: ~$0.05
```

---

## PROMPT CONSTANTS

All prompts are module-level constants in `intelligence/ai.py`.
This makes them easy to find, read, and tweak without digging through logic.

```python
# intelligence/ai.py — prompt constants section

# ── Prioritization ────────────────────────────────────────────────────────

PRIORITIZE_SYSTEM_PROMPT = """
You are an experienced bug bounty hunter scoring recon findings.
Score each finding on its potential to result in a valid, paid vulnerability report.

Score guidelines:
80–100: Near-certain bounty (confirmed takeover candidate, clearly exploitable)
60–79:  High potential (strong signal, needs quick verification)
40–59:  Medium potential (worth investigating, uncertain outcome)
20–39:  Low potential (informational, probably won't pay)
0–19:   Noise (expected behavior, no bounty value)

Scoring hints:
- Subdomain takeover candidates score 75+
- Exposed admin/login panels on non-production score 60+
- New staging/dev/test assets score 40+
- Tech exposure on outdated software scores 50+
- Generic 200 responses on common subdomains score < 20

Respond ONLY in valid JSON. No preamble. No markdown fences.
""".strip()

PRIORITIZE_USER_PROMPT = """
Score these {count} recon findings from an assessment of {target_name}.

Findings:
{findings_json}

Respond as a JSON array with exactly {count} objects in the same order:
[
  {{
    "id": "<finding id>",
    "priority_score": <integer 0-100>,
    "bounty_likelihood": "<low|medium|high|very_high>",
    "reasoning": "<one sentence — why this score>",
    "suggested_action": "<specific next step to VERIFY, not exploit>"
  }}
]
""".strip()


# ── Takeover explanation ──────────────────────────────────────────────────

TAKEOVER_SYSTEM_PROMPT = """
You are a senior bug bounty hunter who specializes in subdomain takeovers.
Explain this finding to another security researcher.

Critical rules:
- Describe only what was found and how to VERIFY it passively
- Do NOT suggest claiming the subdomain, registering accounts, or taking any action
  beyond making HTTP requests to observe behavior
- Do NOT provide steps that would constitute taking over the domain
- If confidence is low, say so explicitly
- Reference the actual CNAME values and fingerprint evidence found

Respond ONLY in valid JSON. No preamble.
""".strip()

TAKEOVER_USER_PROMPT = """
Explain this subdomain takeover candidate:

Subdomain: {asset_value}
CNAME chain: {cname_chain}
Identified service: {takeover_service}
Confidence: {takeover_confidence}
Fingerprint pattern matched: "{fingerprint_pattern}"
HTTP status at subdomain: {http_status}
Response body snippet (first 300 chars):
{body_excerpt}

Respond as JSON:
{{
  "explanation": "<2-3 sentences on why this CNAME is dangling>",
  "why_interesting": "<one sentence on the security significance>",
  "verification_steps": [
    "<step 1: specific passive HTTP check>",
    "<step 2>",
    "<step 3>"
  ],
  "false_positive_indicators": [
    "<what would indicate this is intentional and not vulnerable>"
  ]
}}
""".strip()


# ── Scan summary ──────────────────────────────────────────────────────────

SCAN_SUMMARY_PROMPT = """
You are a security intelligence analyst writing a recon scan summary for a bug bounty hunter.
Be concise. Focus on what is actionable and new. Format as clean Markdown.
Keep total length under 400 words.

Write a summary for this completed recon scan:

Target: {target_name} ({root_domains})
Duration: {duration}

Results:
- Total subdomains: {total_subdomains}
- Alive: {alive_count} | New: {new_count} | Gone: {gone_count} | Changed: {changed_count}
- Takeover candidates: {takeover_count}
- Exposed panels: {panel_count}
- High/critical findings: {high_finding_count}

Top findings (by priority score):
{top_findings}

Notable new assets:
{new_assets}

Write:

## Summary
<two sentences maximum>

## Investigate Immediately
<numbered list, 3–5 items, reference specific subdomains>

## Notable Changes
<skip this section entirely if first scan, otherwise list what changed>

## Suggested Next Steps
<2–3 specific actions>
""".strip()


# ── Full report ───────────────────────────────────────────────────────────

REPORT_SYSTEM_PROMPT = """
You are a senior security researcher writing a professional attack surface assessment.
This report will guide a bug bounty hunter's testing focus.

Standards:
- Reference specific subdomains and evidence throughout
- No generic boilerplate — every sentence should be specific to this target
- Prioritize findings by actual bounty potential, not severity label alone
- Distinguish confirmed from unconfirmed findings clearly
- Keep language technical but direct

Format: clean Markdown. No JSON.
""".strip()
```

---

## AI FAILURE HANDLING

The AI phase is the last phase. If it fails partially, the scan is still
useful — findings exist, scores are just missing. Design for graceful degradation.

```python
# Rules for handling AI failures:

# 1. Batch fails: log + skip, don't crash the whole phase
#    - Finding gets priority_score = NULL (UI shows "unscored")
#    - UI still shows the finding, just without AI score

# 2. Takeover explanation fails: log + skip
#    - Finding still exists with all evidence
#    - ai_explanation stays NULL (UI shows raw evidence only)

# 3. Summary generation fails: log + set fallback
#    scan_run.ai_summary = f"Scan complete. {total} subdomains, {findings} findings. AI summary unavailable."

# 4. ALL LLM calls fail (no API key, quota exceeded): 
#    - Log clear error with instructions: "Set ANTHROPIC_API_KEY or GEMINI_API_KEY"
#    - Mark AI phase as "skipped" not "failed"
#    - Scan marked "complete" anyway — recon data is valid

# UI behavior when AI scores are missing:
#    - Show findings sorted by heuristic interest_score instead
#    - Show "(AI scoring unavailable)" label where AI score would appear
```

---

## AI PHASE — WHERE IT LIVES IN THE ORCHESTRATOR

```
ReconOrchestrator.run():
  Phase 1: subdomain   ← no LLM
  Phase 2: dns         ← no LLM
  Phase 3: http        ← no LLM
  Phase 4: takeover    ← no LLM (fingerprint matching is deterministic)
  Phase 5: tagging     ← no LLM (regex rules)
  Phase 6: scoring     ← no LLM (heuristic arithmetic)
  Phase 7: ai          ← LLM here and ONLY here

The AI phase receives already-structured data.
It does NOT direct what tools to run.
It does NOT decide what to scan next.
It reads findings, scores them, explains the most interesting ones.
```

---

## ADDING NEW AI TASKS

When adding a new AI-powered feature, follow this pattern exactly:

```
1. Add a new constant: NEW_TASK_PROMPT in intelligence/ai.py
2. Add a new async function: async def explain_X(...) -> dict
3. Use _call(task="...", ...) — add the task name to _pick_model()
4. Handle parse failure gracefully — return None, caller skips
5. Call from recon/phases/ai.py — never call AI from other phases
6. Log every call: model used, input size, output size, success/failure
```

---

## WHAT TO NEVER DO IN AI CODE

```
❌ Never call LLM from subdomain/dns/http/takeover/tagging/scoring phases
❌ Never use LLM to decide which tool to run next (orchestration is deterministic)
❌ Never send raw HTTP responses to LLM (privacy + cost risk)
❌ Never send more than 300 findings in one scan's AI phase
❌ Never retry more than 3 times — if LLM is down, fail fast and continue
❌ Never block the scan on AI failure — AI is enhancement, not core
❌ Never store LLM inputs/outputs in Postgres — write to artifacts/ if needed for debug
❌ Never use streaming API (claude stream=true) — parse whole JSON response at once
❌ Never import langchain, langgraph, openai SDK, google.generativeai — use httpx only
```

---

## DEBUGGING LLM CALLS

Every LLM call must log this at INFO level:

```python
log.info("llm_call",
    task=task,
    model=model,
    input_tokens_estimate=len(prompt) // 4,  # rough estimate
    scan_run_id=scan_run_id,
    batch_size=len(items) if items else 1,
)

# On success:
log.info("llm_call_success",
    task=task,
    output_length=len(response),
    parse_success=parsed is not None,
    duration_ms=elapsed_ms,
)

# On failure:
log.error("llm_call_failed",
    task=task,
    error=str(e),
    attempt=attempt_number,
)
```

To inspect AI behavior during development:
```python
# In ai.py — toggle this env var to save all LLM I/O to disk
if settings.debug_ai:
    with open(f"artifacts/debug_ai/{task}_{timestamp}.json", "w") as f:
        json.dump({"system": system, "user": user, "response": raw}, f, indent=2)
```

---

## REQUIRED API KEYS SUMMARY

```
For LLM to work at all, you need at least ONE of:

  ANTHROPIC_API_KEY   → https://console.anthropic.com
  GEMINI_API_KEY      → https://aistudio.google.com/apikey (free tier available)

For optimal cost (cheap bulk + quality reports):

  ANTHROPIC_API_KEY   (for reports + takeover explanations)
  GEMINI_API_KEY      (for bulk scoring — 10x cheaper)

For recon sources (independent of LLM choice):

  GITHUB_TOKEN        → github.com/settings/tokens
  CHAOS_API_KEY       → chaos.projectdiscovery.io
  VIRUSTOTAL_API_KEY  → virustotal.com/gui/my-apikey
  CENSYS_API_ID       → app.censys.io/account/api
  CENSYS_API_SECRET   → (same page as above)
  SECURITYTRAILS_API_KEY → securitytrails.com/app/account/credentials

None of these are hardcoded. All loaded from environment via config.py.
```
