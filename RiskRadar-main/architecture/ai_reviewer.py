"""
Owned by: Person 2 (Architecture)

OFFLINE AI SECOND-OPINION LAYER
================================
The rule catalog in rules.py is deterministic: same input, same output,
no network, no surprises. That is what we demo.

This file adds an optional second pass: a locally-hosted LLM (Ollama)
looks at the architecture PLUS the deterministic findings and is asked
one narrow question - "what did the rule engine miss?" It runs entirely
on the machine; nothing leaves the building.

WHY IT IS SHAPED THIS WAY
--------------------------
An LLM asked to "find all the security problems" will invent findings
about components that don't exist. That is fine in a brainstorm and
disastrous on a demo screen. So three guardrails:

  1. The LLM never decides pass/fail on a catalog rule. It can only ADD
     suggestions. Deterministic results are never overwritten.
  2. Every suggestion must cite node/flow ids as evidence. Any suggestion
     citing an id that isn't in the model is DROPPED as a hallucination -
     this is enforced in code (see _validate_findings) and unit-tested.
  3. Everything it produces is tagged origin="ai-suggested", so the UI
     and the report can show it separately from verified findings.

OLLAMA SETUP (do this before the demo, it takes a while to pull)
-----------------------------------------------------------------
  1. Install Ollama from https://ollama.com/download
  2. Pull the text-reasoning model named in the project brief:
         ollama pull qwen3:32b
     (On a laptop without a big GPU, `ollama pull qwen3:8b` is far
     faster and still fine for this task - set OLLAMA_MODEL to match.)
  3. Optional but recommended, to stop Ollama unloading the model
     between calls and re-loading it every time (slow):
         setx OLLAMA_KEEP_ALIVE 30m
  4. Leave `ollama serve` running (the installer usually does this).

Two Ollama gotchas the project brief calls out, both handled below:
  * num_ctx defaults to a SMALL context window and silently truncates
    input - your model JSON would get cut in half with no error and the
    review would be nonsense. We set it explicitly.
  * Switching between models causes reload thrashing; hence KEEP_ALIVE.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Optional

from architecture.rules import RuleResult
from schemas.system_model import SystemModel

OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen3:32b")
# Explicit context window. Ollama's default is small and truncates silently.
OLLAMA_NUM_CTX = int(os.getenv("OLLAMA_NUM_CTX", "8192"))
OLLAMA_TIMEOUT = int(os.getenv("OLLAMA_TIMEOUT", "120"))

_PROMPT = """You are a senior security architect reviewing a system design.

Here is the system, as JSON:
{model_json}

An automated rule engine has ALREADY checked the items below. Do not
repeat any of these - they are handled:
{covered}

Your job: identify architectural security concerns the rule engine did
NOT cover. Focus on things that need judgement rather than a field
check: missing components, questionable responsibilities, blast radius,
single points of failure, data handling concerns.

Rules you must follow:
- Only refer to nodes and flows that appear in the JSON above, using
  their exact ids. Never invent a component.
- If you have no genuinely new concern, return an empty list.
- Reply with ONLY a JSON array, no markdown fence, no commentary:

[
  {{"title": "short title",
    "reason": "two sentences explaining the concern and why it matters",
    "evidence_ids": ["node_or_flow_id"],
    "severity": "low|medium|high|critical"}}
]"""


def is_available() -> bool:
    """True if an Ollama server is reachable. Never raises."""
    try:
        import urllib.request
        with urllib.request.urlopen(f"{OLLAMA_HOST}/api/tags", timeout=3) as resp:
            return resp.status == 200
    except Exception:
        return False


def _extract_json_array(text: str) -> list[dict[str, Any]]:
    """Pull a JSON array out of an LLM reply, tolerating markdown fences
    and <think> blocks (qwen3 emits reasoning tags). Returns [] on failure."""
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL)
    text = re.sub(r"```(?:json)?", "", text).strip()
    start, end = text.find("["), text.rfind("]")
    if start == -1 or end == -1 or end < start:
        return []
    try:
        parsed = json.loads(text[start:end + 1])
        return parsed if isinstance(parsed, list) else []
    except json.JSONDecodeError:
        return []


def _validate_findings(model: SystemModel, raw: list[dict[str, Any]]) -> list[RuleResult]:
    """HALLUCINATION GUARD. Keeps only findings whose evidence_ids all
    refer to real nodes or flows in this model. Everything else is
    dropped - silently, because a dropped hallucination is the system
    working correctly, not an error."""
    valid_ids = {n.id for n in model.nodes} | {f.id for f in model.flows}
    out: list[RuleResult] = []
    for i, item in enumerate(raw):
        if not isinstance(item, dict):
            continue
        title = str(item.get("title", "")).strip()
        reason = str(item.get("reason", "")).strip()
        evidence = item.get("evidence_ids") or []
        if not title or not reason or not isinstance(evidence, list) or not evidence:
            continue
        if not all(isinstance(e, str) and e in valid_ids for e in evidence):
            continue  # cites something that doesn't exist -> drop it
        severity = str(item.get("severity", "medium")).lower()
        if severity not in {"low", "medium", "high", "critical"}:
            severity = "medium"
        out.append(RuleResult(
            rule_id=f"AI-review-{i + 1}:{','.join(evidence)}",
            passed=False,
            reason=f"{title} - {reason}",
            severity=severity,
            reference=f"AI second opinion ({OLLAMA_MODEL}, local)",
            origin="ai-suggested",
        ))
    return out


def review(model: SystemModel, deterministic: list[RuleResult]) -> list[RuleResult]:
    """Ask the local model what the catalog missed.

    Returns [] if Ollama isn't running, the model isn't pulled, the reply
    doesn't parse, or every suggestion failed validation. It never raises
    and never changes a deterministic result - worst case you get the
    catalog results alone, which is a complete, demo-able answer.
    """
    if not is_available():
        return []

    covered = "\n".join(f"- {r.rule_id.split(':')[0]}: {r.reason[:90]}"
                        for r in deterministic if not r.passed) or "- (nothing yet)"
    prompt = _PROMPT.format(
        model_json=json.dumps(model.model_dump(mode="json"), indent=2),
        covered=covered,
    )

    try:
        import urllib.request
        payload = json.dumps({
            "model": OLLAMA_MODEL,
            "messages": [{"role": "user", "content": prompt}],
            "stream": False,
            "options": {
                "num_ctx": OLLAMA_NUM_CTX,   # explicit: default truncates silently
                "temperature": 0.2,          # low: we want caution, not creativity
            },
        }).encode()
        req = urllib.request.Request(
            f"{OLLAMA_HOST}/api/chat", data=payload,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=OLLAMA_TIMEOUT) as resp:
            body = json.loads(resp.read())
        content = body.get("message", {}).get("content", "")
    except Exception:
        return []

    return _validate_findings(model, _extract_json_array(content))
