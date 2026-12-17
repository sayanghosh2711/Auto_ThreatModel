"""
Owned by: Person 1 (Ingestion)

The Upload + "confirm what we read" tab.

NOTE: drafted by Person 5 so the demo has a working path end-to-end.
Person 1 owns this file - review it, change anything, it's yours. It is a
thin Streamlit wrapper around code Person 1 already wrote; no parsing
logic lives here. The equivalent Flask version (with the same confidence
review queue) is ingestion/service/main.py + frontend/.

TWO WAYS TO RUN
----------------
1. Standalone:   streamlit run ingestion/ui.py
2. In app.py:    from ingestion.ui import render_ingestion_tab

SESSION-STATE CONTRACT (docs/ui-integration-contract.md)
---------------------------------------------------------
Writes:
  - "current_model"  SystemModel, the CONFIRMED extraction.
                     Person 2's architecture tab reads this.

The model is only published once the user clicks Confirm. An unconfirmed
draft stays local to this tab, because everything downstream treats
current_model as reviewed ground truth.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

import streamlit as st

from ingestion.confidence import build_review_queue, get_confidence_threshold
from ingestion.extract import (
    _extract_from_image_impl,
    _parse_drawio_impl,
    _parse_mermaid_impl,
)
from schemas.system_model import Flow, Metadata, Node, SystemModel, TrustBoundary

KEY_CURRENT_MODEL = "current_model"   # we write this; Person 2 reads it
_DRAFT = "_ingest_draft"              # tab-local: extracted, not yet confirmed
_DRAFT_CONF = "_ingest_draft_conf"    # tab-local: confidence side-channel
_SOURCE_LABEL = "_ingest_source"


def _save_upload(uploaded, suffix: str) -> str:
    """Persist an upload to a temp file - Person 1's parsers take paths."""
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=suffix)
    tmp.write(uploaded.getvalue())
    tmp.close()
    return tmp.name


def _store_draft(model: SystemModel, confidence: dict, source: str) -> None:
    st.session_state[_DRAFT] = model
    st.session_state[_DRAFT_CONF] = confidence or {}
    st.session_state[_SOURCE_LABEL] = source


def _render_extract_controls() -> None:
    """Three input routes, matching Person 1's three parsers."""
    drawio_tab, mermaid_tab, image_tab = st.tabs([".drawio file", "Mermaid", "Diagram image"])

    with drawio_tab:
        uploaded = st.file_uploader("drawio export", type=["drawio", "xml"], key="_up_drawio")
        page = st.text_input("Page name (optional)", key="_up_page",
                             help="Leave blank to auto-pick the DFD-looking page.")
        if uploaded and st.button("Extract", key="_btn_drawio"):
            path = _save_upload(uploaded, ".drawio")
            try:
                model, conf = _parse_drawio_impl(path, page_name=page or None)
                _store_draft(model, conf, f"`{uploaded.name}`")
            except Exception as exc:  # noqa: BLE001 - malformed export shouldn't crash the tab
                st.error(f"Could not parse that drawio file: {exc}")

    with mermaid_tab:
        text = st.text_area("Mermaid flowchart", height=160, key="_up_mermaid",
                            placeholder="flowchart TD\n  A[Web client] --> B[(Ledger DB)]")
        if text.strip() and st.button("Extract", key="_btn_mermaid"):
            tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".mmd", mode="w", encoding="utf-8")
            tmp.write(text)
            tmp.close()
            try:
                model, conf = _parse_mermaid_impl(tmp.name)
                _store_draft(model, conf, "pasted Mermaid")
            except Exception as exc:  # noqa: BLE001
                st.error(f"Could not parse that Mermaid diagram: {exc}")

    with image_tab:
        st.caption(
            "Uses the vision backend configured by the P1_VISION_* environment "
            "variables (mock / ollama / openai_compatible)."
        )
        uploaded = st.file_uploader("Diagram image", type=["png", "jpg", "jpeg"], key="_up_image")
        if uploaded and st.button("Extract", key="_btn_image"):
            path = _save_upload(uploaded, Path(uploaded.name).suffix)
            try:
                model, conf = _extract_from_image_impl(path)
                _store_draft(model, conf, f"`{uploaded.name}` (vision)")
            except Exception as exc:  # noqa: BLE001 - backend may be unconfigured
                st.error(f"Vision extraction failed: {exc}")


def _render_review_queue(model: SystemModel, confidence: dict) -> None:
    """Anything the parser wasn't sure about, worst first."""
    queue = build_review_queue(model, confidence)
    if not queue:
        st.success("Nothing flagged for review — every item scored above the confidence threshold.")
        return
    st.warning(
        f"{len(queue)} item(s) scored below the review threshold "
        f"({get_confidence_threshold():.2f}). Check these carefully before confirming."
    )
    st.table([
        {
            "type": item["kind"],
            "id": item["id"],
            "what": item["name"],
            "confidence": f"{item['confidence']:.2f}",
            "why flagged": item["reason"],
        }
        for item in queue
    ])


def _rebuild_boundaries(node_rows: list[dict], original: list[TrustBoundary]) -> list[TrustBoundary]:
    """Regenerate boundaries from the edited trust_zone values, keeping the
    original ids where a zone name still exists so nothing downstream sees
    a boundary id change for no reason."""
    by_name = {tb.name: tb.id for tb in original}
    zones: dict[str, list[str]] = {}
    for row in node_rows:
        if row.get("id") and row.get("trust_zone"):
            zones.setdefault(row["trust_zone"], []).append(row["id"])
    return [
        TrustBoundary(id=by_name.get(name, f"tb_{i}"), name=name, node_ids=ids)
        for i, (name, ids) in enumerate(zones.items(), start=1)
    ]


def _edit_and_confirm(model: SystemModel) -> None:
    """Editable tables, then publish the corrected model downstream."""
    st.write("**Nodes** — correct anything the parser got wrong.")
    nodes_edited = st.data_editor(
        [
            {"id": n.id, "name": n.name, "kind": n.kind.value, "trust_zone": n.trust_zone}
            for n in model.nodes
        ],
        num_rows="dynamic",
        use_container_width=True,
        key="_edit_nodes",
        column_config={
            "kind": st.column_config.SelectboxColumn(
                options=["external", "process", "datastore"], required=True
            )
        },
    )

    st.write("**Flows** — a blank encrypted/authenticated cell means *unknown*, "
             "which is not the same as false.")
    flows_edited = st.data_editor(
        [
            {
                "id": f.id,
                "source": f.source,
                "target": f.target,
                "protocol": f.protocol,
                "encrypted": f.encrypted,
                "authenticated": f.authenticated,
                "data_classification": f.data_classification,
            }
            for f in model.flows
        ],
        num_rows="dynamic",
        use_container_width=True,
        key="_edit_flows",
    )

    if not st.button("Confirm and send to Architecture", type="primary"):
        return

    try:
        confirmed = SystemModel(
            metadata=Metadata(
                title=model.metadata.title,
                version=model.metadata.version,
                source=model.metadata.source,
            ),
            nodes=[Node(**row) for row in nodes_edited if row.get("id")],
            flows=[Flow(**row) for row in flows_edited if row.get("id")],
            trust_boundaries=_rebuild_boundaries(nodes_edited, model.trust_boundaries),
        )
    except Exception as exc:  # noqa: BLE001 - surfaces pydantic validation errors
        st.error(f"That didn't validate against the schema: {exc}")
        return

    # Referential integrity: a flow pointing at a node that no longer exists
    # would break every downstream stage, so catch it here rather than three
    # tabs later.
    node_ids = {n.id for n in confirmed.nodes}
    dangling = [
        f.id for f in confirmed.flows
        if f.source not in node_ids or f.target not in node_ids
    ]
    if dangling:
        st.error(f"These flows reference a node that doesn't exist: {', '.join(dangling)}")
        return

    st.session_state[KEY_CURRENT_MODEL] = confirmed
    st.success(
        f"Confirmed — {len(confirmed.nodes)} node(s), {len(confirmed.flows)} flow(s) "
        "sent to the Architecture tab."
    )


def render_ingestion_tab() -> None:
    """Upload a diagram, review low-confidence items, correct, confirm."""
    st.subheader("Upload")
    st.caption("Extract a SystemModel from a diagram, check what was read, then confirm it.")

    _render_extract_controls()

    model: SystemModel | None = st.session_state.get(_DRAFT)
    if model is None:
        st.info("Upload a diagram above to get started.")
        return

    st.divider()
    st.write(
        f"Extracted from {st.session_state.get(_SOURCE_LABEL, 'an upload')} — "
        f"{len(model.nodes)} node(s), {len(model.flows)} flow(s)."
    )

    _render_review_queue(model, st.session_state.get(_DRAFT_CONF, {}))
    st.divider()
    _edit_and_confirm(model)

    with st.expander("Raw extracted JSON"):
        st.code(model.model_dump_json(indent=2), language="json")


def main() -> None:
    st.set_page_config(page_title="RiskRadar - Upload", layout="wide")
    render_ingestion_tab()


if __name__ == "__main__":
    main()
