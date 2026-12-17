"""
Owned by: Person 3 (Threats)

The Threats tab.

NOTE: drafted by Person 5 so the demo has a working path end-to-end.
Person 3 owns this file - review it, change anything, it's yours. All the
real work happens in threats/generate.py; this is only presentation.

TWO WAYS TO RUN
----------------
1. Standalone:   streamlit run threats/ui.py
2. In app.py:    from threats.ui import render_threats_tab

SESSION-STATE CONTRACT (docs/ui-integration-contract.md)
---------------------------------------------------------
Reads:
  - "accepted_model"  SystemModel, written by Person 2.
Writes:
  - "threats"         list[Threat]. Person 4's drift tab reads this to
                      filter the Checkmarx scan by CWE.

WHY accepted_model AND NOT THE AUTO-UPGRADED MODEL
---------------------------------------------------
Section 4 of the integration contract, and the one thing here that would
silently produce wrong output: pipeline.py applies every fix
automatically, but the UI lets a human untick fixes they don't want.
Those are different models. Generating threats from the auto-upgraded one
would describe a design the user explicitly rejected - and it would look
completely normal on screen, which is what makes it dangerous.
"""
from __future__ import annotations

import json
from pathlib import Path

import streamlit as st

from schemas.system_model import SystemModel
from threats.generate import (
    STRIDE_CATEGORIES,
    Threat,
    generate_threats,
    threat_to_dict,
)

KEY_ACCEPTED_MODEL = "accepted_model"  # Person 2 writes this
KEY_THREATS = "threats"                # we write this; Person 4 reads it

# Person 3's vocabulary is capitalised (CRITICAL, HIGH, MEDIUM, LOW in
# generate.py). Lowercasing on lookup so a change of case upstream can't
# silently make these counters read zero.
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_FIXTURE = Path(__file__).resolve().parent.parent / "data" / "sample_system_model.json"


def _coerce(value) -> SystemModel | None:
    """Accept a SystemModel, a dict, or a JSON string - same convention as
    Person 2's and Person 4's tabs, so upstream doesn't have to match an
    exact shape."""
    if value is None:
        return None
    if isinstance(value, SystemModel):
        return value
    try:
        if isinstance(value, str):
            return SystemModel.model_validate_json(value)
        return SystemModel.model_validate(value)
    except Exception:  # noqa: BLE001 - a malformed upstream value isn't fatal
        return None


def _severity_sort_key(threat: Threat) -> tuple[int, str]:
    return (_SEVERITY_ORDER.get((threat.severity or "").lower(), 4), threat.title)


def render_threats_tab() -> None:
    """Generate and display the STRIDE threat list for the accepted model."""
    st.subheader("Threats")

    model = _coerce(st.session_state.get(KEY_ACCEPTED_MODEL))
    source = "the model accepted on the Architecture tab"

    if model is None:
        st.info(
            "No accepted model yet — run the Architecture tab and accept an upgrade "
            "first, so threats describe the design you actually chose."
        )
        if not st.checkbox("Use the shared fixture instead (for testing this tab alone)"):
            return
        model = SystemModel.model_validate(json.loads(_FIXTURE.read_text()))
        source = "the shared sample fixture"

    st.caption(f"Generating from {source} — {len(model.nodes)} node(s), {len(model.flows)} flow(s).")

    # Deterministic and offline: the rule engine is the contract, AI
    # enrichment is optional and not wired in here.
    threats = generate_threats(model)
    st.session_state[KEY_THREATS] = threats   # published for Person 4

    if not threats:
        st.success("No threats matched. Worth double-checking the model actually has external-facing flows.")
        return

    # --- headline numbers ------------------------------------------------
    by_severity: dict[str, int] = {}
    for t in threats:
        key = (t.severity or "").lower()
        by_severity[key] = by_severity.get(key, 0) + 1

    cols = st.columns(4)
    cols[0].metric("Threats", len(threats))
    cols[1].metric("Critical", by_severity.get("critical", 0))
    cols[2].metric("High", by_severity.get("high", 0))
    cols[3].metric("With a CWE", sum(1 for t in threats if t.cwe))

    # --- filters ---------------------------------------------------------
    present_categories = sorted({t.stride_category for t in threats} & set(STRIDE_CATEGORIES))
    chosen = st.multiselect(
        "STRIDE category", options=present_categories, default=present_categories
    )
    shown = [t for t in threats if t.stride_category in chosen]
    shown.sort(key=_severity_sort_key)

    if not shown:
        st.info("No threats in the selected categories.")
        return

    st.table([
        {
            "severity": t.severity,
            "STRIDE": t.stride_category,
            "threat": t.title,
            "CWE": t.cwe or "—",
            "affects": ", ".join(t.affected_node_ids) or "—",
        }
        for t in shown
    ])

    st.caption(
        f"{len(shown)} of {len(threats)} shown. Person 4's scan is filtered to the "
        "CWEs above, so a threat without a CWE won't guide the code scan."
    )

    st.download_button(
        "Download threat model JSON",
        data=json.dumps([threat_to_dict(t) for t in threats], indent=2),
        file_name="threats.json",
        mime="application/json",
    )


def main() -> None:
    st.set_page_config(page_title="RiskRadar - Threats", layout="wide")
    render_threats_tab()


if __name__ == "__main__":
    main()
