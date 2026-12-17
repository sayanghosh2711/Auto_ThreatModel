"""
Owned by: Person 1 (Ingestion)

Confidence flagging for the ingestion service's confirm-and-correct screen.

schemas/system_model.py has no field for "how sure was the parser about
this" - that's deliberate, since confidence is an ingestion-time concern,
not part of the shared contract every downstream stage reads. So instead of
carrying confidence inside Node/Flow, the *_impl() variants in extract.py
return it as a side-channel dict alongside the SystemModel, and this module
turns that into a human-facing review queue: a flat list of "here's what
you should double-check", sorted worst-first, that the frontend renders
directly without needing to know anything about SystemModel's shape.
"""
from __future__ import annotations

import os
from typing import TypedDict

from schemas.system_model import SystemModel


class ReviewItem(TypedDict):
    kind: str            # "node" | "flow"
    id: str
    name: str
    confidence: float
    reason: str


def get_confidence_threshold() -> float:
    return float(os.environ.get("P1_CONFIDENCE_THRESHOLD", "0.7"))


def build_review_queue(
    model: SystemModel,
    confidence: dict[str, dict[str, float]],
    threshold: float | None = None,
) -> list[ReviewItem]:
    """Return every node/flow below `threshold`, worst-first.

    `confidence` is the {"nodes": {...}, "flows": {...}} map returned
    alongside a SystemModel by extract.py's _parse_drawio_impl /
    _parse_mermaid_impl / _extract_from_image_impl.
    """
    threshold = get_confidence_threshold() if threshold is None else threshold
    node_confidence = confidence.get("nodes", {})
    flow_confidence = confidence.get("flows", {})

    queue: list[ReviewItem] = []
    for node in model.nodes:
        score = node_confidence.get(node.id)
        if score is not None and score < threshold:
            queue.append({
                "kind": "node",
                "id": node.id,
                "name": node.name,
                "confidence": score,
                "reason": _reason_for(node.name, score),
            })
    for flow in model.flows:
        score = flow_confidence.get(flow.id)
        if score is not None and score < threshold:
            queue.append({
                "kind": "flow",
                "id": flow.id,
                "name": f"{flow.source} \u2192 {flow.target}",
                "confidence": score,
                "reason": _reason_for(flow.protocol, score),
            })
    queue.sort(key=lambda item: item["confidence"])
    return queue


def _reason_for(label: str | None, confidence: float) -> str:
    if not label or not str(label).strip():
        return "Missing or unclear label"
    if confidence < 0.5:
        return "Low-confidence extraction"
    return "Below review threshold"
