"""
Owned by: Person 1 (Ingestion)

Pluggable vision backends for extract_from_image() in extract.py.

Ported from the standalone person1_ingestion_service prototype (Flask app,
27 unit tests, manually walked through end-to-end) and adapted to feed
SystemModel instead of that prototype's own elements/connections schema.

Three backends, selected via P1_VISION_BACKEND:

    mock              - deterministic fake output, zero setup. Good for
                         developing/testing the rest of the pipeline without
                         a GPU or any model server running.
    ollama            - a local Ollama server (http://localhost:11434 by
                         default). Point P1_VISION_MODEL at whatever
                         vision model you've pulled (e.g. "qwen2.5vl:7b").
    openai_compatible - any /v1/chat/completions endpoint that accepts
                         image content blocks: DashScope (Qwen3-VL),
                         self-hosted vLLM, OpenAI itself, etc.

All backends return a plain dict shaped like:
    {"elements":   [{"name": ..., "type": ..., "confidence": ...}, ...],
     "connections": [{"source_name": ..., "target_name": ..., "label": ...,
                       "confidence": ...}, ...]}

extract.py normalizes that into a SystemModel.
"""
from __future__ import annotations

import base64
import json
import mimetypes
import os
import re
from typing import Optional

import requests

try:
    from dotenv import load_dotenv
    # Read .env into the process environment before anything below reads
    # os.environ - this is the ONLY place that happens in this project, so
    # every P1_VISION_* var must be set (in .env, or already exported in
    # the shell) before this module is first imported. If python-dotenv
    # isn't installed, .env is silently not loaded and you'll need to set
    # these as real environment variables instead (see the README for the
    # PowerShell/bash syntax for that).
    load_dotenv()
except ImportError:  # pragma: no cover - python-dotenv is in requirements.txt
    pass

# --- Config (env-overridable, same var names as the original prototype so
# an existing .env / shell setup keeps working unchanged) -------------------
VISION_BACKEND = os.environ.get("P1_VISION_BACKEND", "mock")
VISION_MODEL = os.environ.get("P1_VISION_MODEL", "qwen2.5vl:7b")
VISION_API_BASE = os.environ.get("P1_VISION_API_BASE", "http://localhost:11434")
VISION_API_KEY = os.environ.get("P1_VISION_API_KEY", "")
VISION_TIMEOUT_SECONDS = int(os.environ.get("P1_VISION_TIMEOUT_SECONDS", "120"))
# Ollama defaults to a very small max-output-token budget (num_predict).
# A diagram with more than a couple of nodes will not fit in that budget,
# so the JSON gets cut off mid-object -- this was the #1 cause of "Ollama
# gives the wrong output" (it wasn't wrong, it was truncated). Give it a
# generous budget by default, override with P1_VISION_MAX_TOKENS if needed.
VISION_MAX_TOKENS = int(os.environ.get("P1_VISION_MAX_TOKENS", "4096"))

ELEMENT_TYPES = {"process", "datastore", "external_entity", "actor"}

EXTRACTION_PROMPT = """You are analyzing a software architecture / data-flow diagram image.
Identify every distinct box, shape, or labeled node, and every arrow/connection between them.

Respond with ONLY a JSON object (no markdown fences, no prose) in exactly this shape:
{
  "elements": [
    {"name": "<label as shown>", "type": "<process|datastore|external_entity|actor>", "confidence": <0.0-1.0>}
  ],
  "connections": [
    {"source_name": "<matching an element name above>", "target_name": "<matching an element name above>", "label": "<arrow label or empty string>", "confidence": <0.0-1.0>}
  ]
}

Rules:
- "type" must be one of: process, datastore, external_entity, actor.
  process = application/service logic, datastore = database/cache/file store,
  external_entity = third party system outside your control, actor = a human user.
- confidence should reflect how legible/unambiguous each shape and label was.
- Do not invent elements or connections that are not visibly in the image.
  If you are not confident something is there, leave it out rather than guessing.
- Getting the element count right matters more than being thorough.
"""

_RETRY_NUDGE = (
    "\n\nYour previous reply could not be parsed as JSON matching the shape "
    "above. Reply again with ONLY the raw JSON object - no markdown fences, "
    "no explanation, nothing before or after the braces."
)


class VisionBackendError(RuntimeError):
    pass


class MockVisionBackend:
    """
    Deterministic stand-in for a real vision model. Returns a small,
    plausible extraction so the rest of the pipeline can be developed and
    demoed without any model server running.

    Note: this backend ignores whatever image you actually pass in and
    always returns the same canned elements/connections - it's there to
    exercise the plumbing, not to give you real extractions.
    """

    model = "mock"

    def extract(self, image_path: str) -> dict:
        return {
            "elements": [
                {"name": "Web client", "type": "actor", "confidence": 0.88},
                {"name": "API gateway", "type": "process", "confidence": 0.81},
                {"name": "Auth service", "type": "process", "confidence": 0.77},
                {"name": "Ledger DB", "type": "datastore", "confidence": 0.9},
            ],
            "connections": [
                {"source_name": "Web client", "target_name": "API gateway",
                 "label": "HTTPS", "confidence": 0.85},
                {"source_name": "API gateway", "target_name": "Auth service",
                 "label": "HTTP", "confidence": 0.6},
                {"source_name": "API gateway", "target_name": "Ledger DB",
                 "label": "TCP", "confidence": 0.83},
            ],
        }


class OllamaVisionBackend:
    """Calls a local Ollama server's /api/generate endpoint."""

    def __init__(self, model=None, api_base=None, timeout=None, max_tokens=None):
        self.model = model or VISION_MODEL
        self.api_base = (api_base or VISION_API_BASE).rstrip("/")
        self.timeout = timeout or VISION_TIMEOUT_SECONDS
        self.max_tokens = max_tokens or VISION_MAX_TOKENS

    def _call(self, prompt: str, image_b64: str) -> str:
        payload = {
            "model": self.model,
            "prompt": prompt,
            "images": [image_b64],
            "stream": False,
            "format": "json",
            # temperature=0 for determinism; num_predict raised well past
            # Ollama's small default so multi-element JSON doesn't get cut
            # off mid-object (see VISION_MAX_TOKENS comment above).
            "options": {"temperature": 0, "num_predict": self.max_tokens},
        }
        try:
            resp = requests.post(f"{self.api_base}/api/generate", json=payload, timeout=self.timeout)
            resp.raise_for_status()
        except requests.RequestException as e:
            raise VisionBackendError(
                f"Could not reach Ollama at {self.api_base}. Is `ollama serve` running "
                f"and has `ollama pull {self.model}` been run? Original error: {e}"
            ) from e
        return resp.json().get("response", "")

    def extract(self, image_path: str) -> dict:
        with open(image_path, "rb") as f:
            image_b64 = base64.b64encode(f.read()).decode("utf-8")

        text = self._call(EXTRACTION_PROMPT, image_b64)
        try:
            return _parse_model_json(text)
        except VisionBackendError:
            # One retry with an explicit nudge - vision models on Ollama
            # occasionally wrap the reply in prose despite "format": "json".
            text = self._call(EXTRACTION_PROMPT + _RETRY_NUDGE, image_b64)
            return _parse_model_json(text)


class OpenAICompatibleBackend:
    """Calls any /v1/chat/completions endpoint that accepts image content blocks."""

    def __init__(self, model=None, api_base=None, api_key=None, timeout=None):
        self.model = model or VISION_MODEL
        self.api_base = (api_base or VISION_API_BASE).rstrip("/")
        self.api_key = api_key or VISION_API_KEY
        self.timeout = timeout or VISION_TIMEOUT_SECONDS

    def _call(self, prompt: str, mime_type: str, image_b64: str) -> str:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        payload = {
            "model": self.model,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": prompt},
                        {"type": "image_url", "image_url": {"url": f"data:{mime_type};base64,{image_b64}"}},
                    ],
                }
            ],
            "temperature": 0,
        }
        try:
            resp = requests.post(
                f"{self.api_base}/v1/chat/completions",
                json=payload, headers=headers, timeout=self.timeout,
            )
            resp.raise_for_status()
        except requests.RequestException as e:
            body = getattr(e.response, "text", "")[:500] if getattr(e, "response", None) else ""
            raise VisionBackendError(
                f"Could not reach vision API at {self.api_base}. Original error: {e}. {body}"
            ) from e
        data = resp.json()
        return data["choices"][0]["message"]["content"]

    def extract(self, image_path: str) -> dict:
        mime_type, _ = mimetypes.guess_type(image_path)
        mime_type = mime_type or "image/png"
        with open(image_path, "rb") as f:
            image_b64 = base64.b64encode(f.read()).decode("utf-8")

        text = self._call(EXTRACTION_PROMPT, mime_type, image_b64)
        try:
            return _parse_model_json(text)
        except VisionBackendError:
            text = self._call(EXTRACTION_PROMPT + _RETRY_NUDGE, mime_type, image_b64)
            return _parse_model_json(text)


def _parse_model_json(text: str) -> dict:
    """Models love to wrap JSON in ```json fences even when told not to. Strip it."""
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip())
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError as e:
        raise VisionBackendError(
            f"Vision model did not return valid JSON (this usually means the "
            f"reply was truncated - try raising P1_VISION_MAX_TOKENS - or the "
            f"model ignored the format instructions). Raw output:\n{text[:500]}"
        ) from e

    if not isinstance(parsed, dict) or "elements" not in parsed:
        # Don't silently return {} - a model that replies with valid JSON in
        # the wrong shape (e.g. {"nodes": [...]}) should fail loudly instead
        # of quietly producing a diagram with 0 nodes.
        raise VisionBackendError(
            f"Vision model returned JSON but not in the expected shape "
            f"(missing 'elements' key). Raw output:\n{text[:500]}"
        )
    return parsed


def get_backend():
    if VISION_BACKEND == "mock":
        return MockVisionBackend()
    if VISION_BACKEND == "ollama":
        return OllamaVisionBackend()
    if VISION_BACKEND == "openai_compatible":
        return OpenAICompatibleBackend()
    raise ValueError(f"Unknown P1_VISION_BACKEND: {VISION_BACKEND!r}")
