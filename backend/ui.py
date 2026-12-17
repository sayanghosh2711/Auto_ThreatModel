"""
Owned by: Person 5 (Platform)

The Overview tab and the docked chat assistant.

TWO WAYS TO RUN THIS
---------------------
1. Standalone, while building:

       streamlit run backend/ui.py

2. Embedded in app.py (the normal path):

       from backend.ui import render_overview_tab
       with tabs[0]:
           render_overview_tab()

SESSION-STATE CONTRACT (docs/ui-integration-contract.md)
---------------------------------------------------------
Writes:
  - "baseline"  SystemModel, the last approved version from storage.
                Person 4's drift tab READS this to decide what to diff
                against; if we never write it, their tab silently falls
                back to the shared fixture forever.
Reads (all optional - every one may be missing if that tab hasn't run):
  - "current_model"   Person 1
  - "rule_results"    Person 2
  - "accepted_model"  Person 2
  - "threats"         Person 3
  - "findings"        Person 4
"""
from __future__ import annotations

import streamlit as st

from backend.store import list_versions, load_baseline
from schemas.system_model import SystemModel

KEY_CURRENT_MODEL = "current_model"    # Person 1 writes
KEY_RULE_RESULTS = "rule_results"      # Person 2 writes
KEY_ACCEPTED_MODEL = "accepted_model"  # Person 2 writes
KEY_THREATS = "threats"                # Person 3 writes
KEY_FINDINGS = "findings"              # Person 4 writes
KEY_BASELINE = "baseline"              # we write this


def _publish_baseline(project_id: str) -> SystemModel | None:
    """Load the last approved version and publish it for Person 4's tab.

    app.py also does this once per rerun; repeating it here keeps the
    Overview tab correct when run standalone (streamlit run backend/ui.py).
    """
    baseline = load_baseline(project_id)
    if baseline is None:
        st.session_state.pop(KEY_BASELINE, None)
    else:
        st.session_state[KEY_BASELINE] = baseline
    return baseline


def render_overview_tab() -> None:
    """Pipeline status at a glance: what's run, what hasn't, and what the
    stored baseline currently looks like."""
    st.subheader("Overview")

    # Read-only on purpose. The editable "Project id" field lives in the
    # Architecture sidebar under the key "project_id"; a second widget with
    # that same key would raise DuplicateWidgetID and take the app down.
    project_id = st.session_state.get("project_id") or "demo"
    st.caption(f"Project: `{project_id}` — change it in the Architecture sidebar.")

    baseline = _publish_baseline(project_id)

    # --- stage status ----------------------------------------------------
    # Reads only. Every stage may legitimately be missing, so nothing here
    # assumes any other tab has run yet.
    threats = st.session_state.get(KEY_THREATS) or []
    findings = st.session_state.get(KEY_FINDINGS) or []
    rule_results = st.session_state.get(KEY_RULE_RESULTS) or []
    failed_rules = [r for r in rule_results if not getattr(r, "passed", True)]

    stages = [
        ("Ingestion", st.session_state.get(KEY_CURRENT_MODEL) is not None, "Person 1"),
        ("Architecture", bool(rule_results), "Person 2"),
        ("Accepted upgrade", st.session_state.get(KEY_ACCEPTED_MODEL) is not None, "Person 2"),
        ("Threats", bool(threats), "Person 3"),
        ("Code findings", bool(findings), "Person 4"),
        ("Baseline saved", baseline is not None, "Person 5"),
    ]
    st.write("**Pipeline status**")
    for label, done, owner in stages:
        st.write(f"{'✅' if done else '⬜'} {label} — {'done' if done else 'not run yet'} ({owner})")

    st.divider()

    # --- headline numbers ------------------------------------------------
    col1, col2, col3 = st.columns(3)
    col1.metric("Rules failed", len(failed_rules) if rule_results else "—")
    col2.metric("Threats", len(threats) if threats else "—")
    col3.metric("Code findings", len(findings) if findings else "—")

    st.divider()

    # --- stored baseline -------------------------------------------------
    st.write("**Stored baseline**")
    if baseline is None:
        st.info(
            f"No saved version for project `{project_id}` yet. "
            "Accept an upgrade on the Architecture tab, or run `python pipeline.py`."
        )
        return

    versions = list_versions(project_id)
    st.caption(
        f"Version {versions[-1]} of {len(versions)} stored · "
        f"source: {baseline.metadata.source}"
    )
    st.write(f"**{baseline.metadata.title}**")

    bcol1, bcol2, bcol3 = st.columns(3)
    bcol1.metric("Nodes", len(baseline.nodes))
    bcol2.metric("Flows", len(baseline.flows))
    bcol3.metric("Trust boundaries", len(baseline.trust_boundaries))

    with st.expander("Nodes and flows"):
        st.write("**Nodes**")
        st.table([
            {"id": n.id, "name": n.name, "kind": n.kind.value, "trust zone": n.trust_zone}
            for n in baseline.nodes
        ])
        st.write("**Flows**")
        st.table([
            {
                "id": f.id,
                "from": f.source,
                "to": f.target,
                "protocol": f.protocol or "unknown",
                # None means unknown, not false - show that distinction, since
                # the whole schema depends on it (see Flow.encrypted).
                "encrypted": "unknown" if f.encrypted is None else str(f.encrypted),
                "authenticated": "unknown" if f.authenticated is None else str(f.authenticated),
                "data": f.data_classification or "unknown",
            }
            for f in baseline.flows
        ])

    st.download_button(
        "Download baseline JSON",
        data=baseline.model_dump_json(indent=2),
        file_name=f"{project_id}-baseline-v{versions[-1]}.json",
        mime="application/json",
    )


def render_chat_assistant() -> None:
    """Docked chat assistant.

    Currently answers from session state only - no model call. Routing
    this through LiteLLM (using AI_PROVIDER_API_KEY from .env) is the next
    step; keeping it offline for now means the demo can't fail on a
    missing key or a flaky provider.
    """
    if "_chat_history" not in st.session_state:
        st.session_state["_chat_history"] = []

    for role, text in st.session_state["_chat_history"]:
        st.chat_message(role).write(text)

    prompt = st.chat_input("Ask about this assessment...")
    if not prompt:
        return

    st.session_state["_chat_history"].append(("user", prompt))
    st.chat_message("user").write(prompt)

    # TODO (Person 5): replace with a LiteLLM call, passing the baseline,
    # threats and findings below as context instead of just counting them.
    baseline = st.session_state.get(KEY_BASELINE)
    threats = st.session_state.get(KEY_THREATS) or []
    findings = st.session_state.get(KEY_FINDINGS) or []
    reply = (
        "The assistant isn't wired to a model yet. Current state: "
        f"{'a baseline is loaded' if baseline else 'no baseline saved'}, "
        f"{len(threats)} threat(s), {len(findings)} code finding(s)."
    )

    st.session_state["_chat_history"].append(("assistant", reply))
    st.chat_message("assistant").write(reply)


def main() -> None:
    st.set_page_config(page_title="RiskRadar - Overview", layout="wide")
    render_overview_tab()


if __name__ == "__main__":
    main()
