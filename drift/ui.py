"""
Owned by: Person 4 (Drift & code scan)

The "Code findings" tab (see docs/ui-integration-contract.md).

TWO WAYS TO RUN THIS
---------------------
1. Standalone, while building (does not need anyone else's code):

       streamlit run drift/ui.py

2. Embedded in Person 5's main app, once it exists:

       from drift.ui import render_drift_tab
       with tabs[4]:
           render_drift_tab()

SESSION-STATE CONTRACT (per docs/ui-integration-contract.md)
-------------------------------------------------------------
Reads:
  - "threats"         list[Threat],   written by Person 3's tab
  - "baseline"        SystemModel,    written by Person 5 (last approved version)
  - "accepted_model"  SystemModel,    written by Person 2 (what the user
                      actually accepted - treated as "current" here, since
                      that's the real candidate for drift comparison)
Writes:
  - "findings"        list[Finding],  read by Person 5

DESIGN NOTES (matches Person 2's established pattern)
-------------------------------------------------------
* Every input has a graceful fallback so this tab works standalone, before
  anyone else's stage has run this session:
    - no baseline saved yet       -> falls back to the shared sample fixture
    - Architecture tab hasn't run -> "current" falls back to the baseline
      itself (i.e. "no drift" until something actually changes it)
    - Threats tab hasn't run      -> threats are generated live from the
      current model instead of read from session_state
* File uploads are provided for both baseline and current so drift can be
  demoed standalone (upload two slightly different SystemModel JSONs)
  without depending on any other tab having run first.
* The scan itself already degrades gracefully (see drift/compare.py's
  run_checkmarx_scan) - this tab just makes that visible rather than
  hiding it, so a failed live scan reads as "working as designed", not
  as a bug.
"""
from __future__ import annotations

import sys
from pathlib import Path

# `streamlit run drift/ui.py` puts the drift/ folder itself on sys.path,
# not the repo root above it - so top-level imports like `schemas` and
# `threats` (siblings of drift/) won't resolve without this. Must run
# before any of our own package imports below.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import json

import streamlit as st

from schemas.system_model import SystemModel
from threats.generate import generate_threats
from drift.compare import diff_models, run_checkmarx_scan

FIXTURE = Path(__file__).resolve().parent.parent / "data" / "sample_system_model.json"

# Shared session-state keys - see docs/ui-integration-contract.md.
# Don't rename these without telling the whole team.
KEY_THREATS = "threats"            # Person 3 writes this
KEY_BASELINE = "baseline"          # Person 5 writes this
KEY_ACCEPTED_MODEL = "accepted_model"  # Person 2 writes this
KEY_FINDINGS = "findings"          # We (Person 4) write this


def _coerce(value) -> SystemModel | None:
    """Accept a SystemModel, a dict, or a JSON string - same convention
    Person 2's tab uses, so upstream tabs don't have to match an exact
    shape."""
    if value is None:
        return None
    if isinstance(value, SystemModel):
        return value
    try:
        if isinstance(value, (str, bytes)):
            value = json.loads(value)
        if isinstance(value, dict):
            return SystemModel.model_validate(value)
    except Exception:
        return None
    return None


def _load_fixture() -> SystemModel:
    return SystemModel.model_validate(json.loads(FIXTURE.read_text()))


def _resolve_baseline(uploaded) -> tuple[SystemModel, str]:
    """Priority: explicit upload > Person 5's saved baseline > shared fixture."""
    if uploaded is not None:
        try:
            return (SystemModel.model_validate(json.loads(uploaded.getvalue())),
                    f"uploaded file `{uploaded.name}`")
        except Exception as exc:
            st.error(f"Could not read that as a SystemModel: {exc}")
            return _load_fixture(), "the shared sample fixture (upload failed)"

    from_storage = _coerce(st.session_state.get(KEY_BASELINE))
    if from_storage is not None:
        return from_storage, "the last approved baseline (Person 5's storage)"

    return _load_fixture(), "the shared sample fixture (no baseline saved yet)"


def _resolve_current(uploaded, baseline: SystemModel) -> tuple[SystemModel, str]:
    """Priority: explicit upload > Person 2's accepted upgrade > same as baseline."""
    if uploaded is not None:
        try:
            return (SystemModel.model_validate(json.loads(uploaded.getvalue())),
                    f"uploaded file `{uploaded.name}`")
        except Exception as exc:
            st.error(f"Could not read that as a SystemModel: {exc}")
            return baseline, "same as baseline (upload failed)"

    from_architecture = _coerce(st.session_state.get(KEY_ACCEPTED_MODEL))
    if from_architecture is not None:
        return from_architecture, "Person 2's accepted upgrade"

    return baseline, "same as baseline (Architecture tab hasn't run this session)"


def render_drift_tab() -> None:
    st.subheader("Drift & code findings")

    with st.sidebar:
        st.markdown("### Drift inputs")
        baseline_file = st.file_uploader(
            "Baseline SystemModel JSON (optional)", type=["json"], key="drift_baseline_upload"
        )
        current_file = st.file_uploader(
            "Current SystemModel JSON (optional)", type=["json"], key="drift_current_upload"
        )
        st.caption("Leave both empty to use the shared session state from the "
                   "Architecture tab, or the sample fixture if that hasn't run yet.")
        st.markdown("### Scan target")
        repo_path = st.text_input(
            "Repo path or URL to scan", value=".",
            help="A local path, or a git URL the cx CLI can clone directly, "
                 "e.g. https://github.com/adeyosemanputra/pygoat.git",
        )

    baseline, baseline_label = _resolve_baseline(baseline_file)
    current, current_label = _resolve_current(current_file, baseline)

    st.caption(f"Baseline: {baseline_label} — {len(baseline.nodes)} nodes, "
               f"{len(baseline.flows)} flows.")
    st.caption(f"Current: {current_label} — {len(current.nodes)} nodes, "
               f"{len(current.flows)} flows.")

    # ================= DRIFT =================
    st.markdown("### Drift check")
    result = diff_models(baseline, current)

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Added nodes", len(result.added_nodes))
    c2.metric("Removed nodes", len(result.removed_nodes))
    c3.metric("Added flows", len(result.added_flows))
    c4.metric("Removed flows", len(result.removed_flows))

    if result.changed:
        st.warning("Drift detected — the current design differs from the approved "
                   "baseline. This is what would re-trigger scoring, threats, and "
                   "the scan in the full pipeline (see pipeline.py's check_for_drift).")
        if result.added_nodes:
            st.write(f"**Added nodes:** {', '.join(result.added_nodes)}")
        if result.removed_nodes:
            st.write(f"**Removed nodes:** {', '.join(result.removed_nodes)}")
        if result.added_flows:
            st.write(f"**Added flows:** {', '.join(result.added_flows)}")
        if result.removed_flows:
            st.write(f"**Removed flows:** {', '.join(result.removed_flows)}")
    else:
        st.success("No drift — the current design matches the last approved baseline.")

    st.divider()

    # ================= GUIDED SCAN =================
    st.markdown("### Guided scan")
    threats = st.session_state.get(KEY_THREATS)
    if not threats:
        st.caption("No threats in session state yet (Threats tab hasn't run this "
                   "session) — generating them directly from the current model instead.")
        threats = generate_threats(current)

    st.caption(f"{len(threats)} threat(s) will guide this scan.")
    with st.expander("Show threats guiding the scan"):
        for t in threats:
            st.write(f"**[{t.severity}]** {t.stride_category} · "
                     f"{t.cwe or 'no CWE'} — {t.title}")

    if st.button("Run guided Checkmarx scan", type="primary"):
        with st.spinner("Running scan (falls back to placeholder findings if "
                        "Checkmarx isn't reachable)..."):
            findings = run_checkmarx_scan(repo_path, threats)
        st.session_state[KEY_FINDINGS] = findings  # published for Person 5

        is_placeholder = any(f.id.startswith("placeholder-") for f in findings)
        if is_placeholder:
            st.warning("Live Checkmarx scan wasn't available — showing placeholder "
                       "findings instead. This is graceful degradation working as "
                       "designed, not a crash.")
        else:
            st.success(f"Scan complete — {len(findings)} finding(s) matched a "
                       f"predicted threat.")

        for f in findings:
            with st.container(border=True):
                st.write(f"**{f.file_path}:{f.line}**")
                st.caption(f"linked threat: {f.threat_id}")
                st.write(f.description)
    elif st.session_state.get(KEY_FINDINGS):
        st.caption("Showing results from the last run this session:")
        for f in st.session_state[KEY_FINDINGS]:
            with st.container(border=True):
                st.write(f"**{f.file_path}:{f.line}**")
                st.caption(f"linked threat: {f.threat_id}")
                st.write(f.description)


def main() -> None:
    st.set_page_config(page_title="Code findings", layout="wide")
    st.title("Drift & code findings")
    render_drift_tab()


if __name__ == "__main__":
    main()