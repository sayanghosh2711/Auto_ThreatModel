"""
Owned by: Person 2 (Architecture)

The Architecture + Improved-design tabs.

TWO WAYS TO RUN THIS
---------------------
1. Standalone, while you're building (does not need anyone else's code):

       streamlit run architecture/ui.py

2. Embedded in Person 5's main app, once it exists. They just do:

       from architecture.ui import render_architecture_tab
       with tab_architecture:
           render_architecture_tab()

   Written this way on purpose so nothing has to be rewritten at
   integration time.

DESIGN NOTES (why it's built like this)
----------------------------------------
* The findings list shows PASSES as well as failures, because "checked,
  fine" and "never looked at" are different things and a reviewer needs
  to tell them apart.

* Accept/reject is per-finding. propose_upgrade() only applies the
  fixes in the list it's handed, so unchecking a box genuinely means
  that fix is not applied - there is no separate "undo" path that could
  drift out of sync.

* The "what will change" panel is computed by diffing the before and
  after models (architecture/render.diff_models), NOT by reading what
  the rules claim they'll do. Fixes overlap - accepting an encryption
  fix also upgrades a plaintext protocol, since you can't encrypt over
  plain HTTP - so a list of rule intentions would double-count and
  mislead. The diff is ground truth.

* Nothing is saved until you press Save. Accepting fixes only builds a
  candidate model in session state.

* Saving tries Person 5's backend.store.save_version() first, and falls
  back to writing a local JSON file if that stage isn't finished yet.
  This is the "graceful degradation" rule from the project brief: the
  demo must never crash because someone else's stage isn't done.
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import streamlit as st

from architecture.render import changed_flow_ids, diff_models, to_dot
from architecture.rules import RuleResult
from architecture.score import propose_upgrade, score_model, summarize
from schemas.system_model import SystemModel

FIXTURE = Path(__file__).resolve().parent.parent / "data" / "sample_system_model.json"
LEGACY_FIXTURE = Path(__file__).resolve().parent.parent / "data" / "sample_legacy_design.json"
LOCAL_SAVE_DIR = Path(__file__).resolve().parent.parent / "data" / "saved_versions"

SEVERITY_ORDER = ["critical", "high", "medium", "low"]
SEVERITY_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪"}


# ---------------------------------------------------------------------------
# Shared session-state keys. These are the agreed hand-off points between
# tabs - see docs/ui-integration-contract.md. Streamlit re-runs the whole
# script on every click, so session_state is the only way tabs pass work
# to each other.
# ---------------------------------------------------------------------------
KEY_CURRENT_MODEL = "current_model"    # Person 1 writes this
KEY_RULE_RESULTS = "rule_results"      # Person 2 (us) writes this
KEY_ACCEPTED_MODEL = "accepted_model"  # Person 2 (us) writes; Person 3 reads
KEY_BASELINE = "baseline"              # Person 5 writes


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------
def _coerce(value) -> SystemModel | None:
    """Accept either a SystemModel or the raw dict/JSON form of one.

    Person 1's tab might leave either shape in session_state, so we take
    both rather than making them match our expectation exactly.
    """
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


def _resolve_model(uploaded) -> tuple[SystemModel | None, str]:
    """Pick the model to review, in priority order:

      1. A file the user uploaded here (explicit override, wins over all).
      2. Person 1's extraction, if their tab has produced one - picked up
         automatically the moment it appears, with no code change needed
         on either side.
      3. The shared sample fixture, so this tab is always usable while
         Person 1's stage is still a stub.

    Returns (model, human-readable description of where it came from).
    """
    if uploaded is not None:
        try:
            model = SystemModel.model_validate(json.loads(uploaded.getvalue()))
            return model, f"uploaded file `{uploaded.name}`"
        except Exception as exc:
            st.error(f"Could not read that file as a SystemModel: {exc}")
            return None, ""

    from_ingestion = _coerce(st.session_state.get(KEY_CURRENT_MODEL))
    if from_ingestion is not None:
        source = from_ingestion.metadata.source or "ingestion"
        return from_ingestion, f"Person 1's extraction (source: `{source}`)"

    chosen = st.session_state.get("_arch_demo_choice", "")
    if "Legacy" in chosen and LEGACY_FIXTURE.exists():
        try:
            return (SystemModel.model_validate(json.loads(LEGACY_FIXTURE.read_text())),
                    "the legacy order platform sample")
        except Exception:
            pass

    try:
        model = SystemModel.model_validate(json.loads(FIXTURE.read_text()))
        return model, "the shared sample fixture"
    except Exception as exc:
        st.error(f"Could not load the sample fixture: {exc}")
        return None, ""


def _save(project_id: str, model: SystemModel) -> str:
    """Persist the accepted model. Prefers Person 5's store; falls back to
    a local file so the demo works even if that stage isn't finished."""
    try:
        from backend.store import save_version
        version = save_version(project_id, model)
        return f"Saved to the shared store as version {version}."
    except (NotImplementedError, ImportError, Exception) as exc:
        LOCAL_SAVE_DIR.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        path = LOCAL_SAVE_DIR / f"{project_id}-v{model.metadata.version}-{stamp}.json"
        path.write_text(json.dumps(model.model_dump(mode="json"), indent=2))
        reason = "not implemented yet" if isinstance(exc, (NotImplementedError, ImportError)) \
            else f"unavailable ({exc})"
        return (f"Shared store is {reason}, so this was saved locally instead:\n"
                f"`{path}`")


# ---------------------------------------------------------------------------
# The tab
# ---------------------------------------------------------------------------
def render_architecture_tab() -> None:
    st.subheader("Architecture review")

    with st.sidebar:
        st.markdown("### Input")
        uploaded = st.file_uploader("SystemModel JSON", type=["json"])
        st.caption("Leave empty to use Person 1's extraction if available, "
                   "otherwise the shared fixture.")
        demo_choice = st.selectbox(
            "or pick a built-in sample",
            ["Shared fixture (payments platform)",
             "Legacy order platform (poorly designed — shows design upgrades)"],
        )
        st.markdown("### Options")
        use_ai = st.checkbox(
            "Add local AI second opinion", value=False,
            help="Asks a locally-running Ollama model what the rule engine missed. "
                 "Suggestions are advisory only, are never auto-applied, and any "
                 "that reference components not in the diagram are discarded. "
                 "Does nothing if Ollama isn't running.",
        )
        # key= lets the Overview and Code-findings tabs read the same
        # project id instead of each keeping their own copy.
        project_id = st.text_input("Project id", value="demo", key="project_id")

    st.session_state["_arch_demo_choice"] = demo_choice
    model, source_label = _resolve_model(uploaded)
    if model is None:
        return

    if st.session_state.get(KEY_CURRENT_MODEL) is not None and uploaded is None:
        st.success(f"Reviewing {source_label} — "
                   f"**{model.metadata.title}**, {len(model.nodes)} nodes, "
                   f"{len(model.flows)} flows.")
    else:
        st.caption(f"Reviewing {source_label} — {len(model.nodes)} nodes, "
                   f"{len(model.flows)} flows. This tab switches to Person 1's "
                   f"extraction automatically as soon as their stage produces one.")

    # Re-score whenever the input or the AI toggle changes. The signature
    # includes the model's contents, so Person 1 re-running their extraction
    # re-triggers scoring here without any manual refresh.
    signature = (model.metadata.title, model.metadata.version, model.metadata.source,
                 tuple(sorted(n.id for n in model.nodes)),
                 tuple(sorted((f.id, f.encrypted, f.authenticated, f.protocol)
                              for f in model.flows)),
                 use_ai, uploaded.name if uploaded else source_label)
    if st.session_state.get("_arch_sig") != signature:
        with st.spinner("Scoring architecture..."):
            st.session_state["_arch_results"] = score_model(model, use_ai_review=use_ai)
        st.session_state["_arch_sig"] = signature
        st.session_state["_arch_saved_msg"] = None

    results: list[RuleResult] = st.session_state["_arch_results"]
    st.session_state[KEY_RULE_RESULTS] = results   # published for other tabs
    stats = summarize(results)
    failures = [r for r in results if not r.passed]

    # ---- headline numbers ----
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Checks run", stats["total_checks"])
    c2.metric("Passed", stats["passed"])
    c3.metric("Failed", stats["failed"])
    c4.metric("Critical", stats["failed_by_severity"].get("critical", 0))

    if stats["ai_suggestions"]:
        st.info(f"{stats['ai_suggestions']} additional AI suggestion(s) included below, "
                f"marked separately. These are advisory and are never auto-applied.")
    elif use_ai:
        st.warning("AI review produced nothing. Either Ollama isn't running, the model "
                   "isn't pulled, or every suggestion referenced a component that "
                   "isn't in this diagram (those are discarded on purpose).")

    tab_findings, tab_current, tab_improved = st.tabs(
        ["Findings & fixes", "Current design", "Improved design"]
    )

    # ================= FINDINGS =================
    with tab_findings:
        if not failures:
            st.success("Every check passed. Nothing to fix.")
            st.session_state[KEY_ACCEPTED_MODEL] = model
            st.session_state["_arch_candidate"] = model
        else:
            accepted: list[RuleResult] = []

            # ---- DESIGN UPGRADES (the headline) ----
            design = [r for r in failures if r.rule_id.startswith("DESIGN-")]
            if design:
                st.markdown("### Design upgrades")
                st.caption("These change the **shape** of the architecture — they add "
                           "components and reroute traffic, rather than changing a "
                           "setting. Tick one to see it appear in the Improved design.")
                for r in design:
                    key = f"acc::{r.rule_id}"
                    with st.container(border=True):
                        checked = st.checkbox(
                            f"{SEVERITY_ICON[r.severity]} **{r.rule_id}**",
                            value=True, key=key,
                        )
                        st.write(r.reason)
                        st.caption(f"pattern source: {r.reference}")
                    if checked:
                        accepted.append(r)
                st.divider()

            st.markdown("### Security settings")
            st.caption("These change settings on existing connections (encryption, "
                       "authentication). Items showing a dash need a human decision "
                       "and aren't auto-applied.")
            for severity in SEVERITY_ORDER:
                group = [r for r in failures
                         if r.severity == severity and r.origin == "deterministic"
                         and not r.rule_id.startswith("DESIGN-")]
                if not group:
                    continue
                st.markdown(f"#### {SEVERITY_ICON[severity]} {severity.title()} "
                            f"({len(group)})")
                for i, r in enumerate(group):
                    from architecture.rules import rule_by_id
                    rule = rule_by_id(r.rule_id)
                    fixable = rule is not None and rule.auto_fix != "none"
                    key = f"acc::{r.rule_id}"

                    left, right = st.columns([1, 14])
                    with left:
                        if fixable:
                            checked = st.checkbox("", value=True, key=key,
                                                  label_visibility="collapsed")
                        else:
                            st.markdown("&nbsp;&nbsp;—", unsafe_allow_html=True)
                            checked = False
                    with right:
                        st.markdown(f"**`{r.rule_id}`**")
                        st.write(r.reason)
                        note = "" if fixable else "  ·  _needs a human design decision_"
                        st.caption(f"source: {r.reference}{note}")

                    if fixable and checked:
                        accepted.append(r)

            ai_items = [r for r in failures if r.origin == "ai-suggested"]
            if ai_items:
                st.markdown("#### 🤖 AI suggestions (advisory, not auto-applied)")
                st.caption("Generated by a local model. Treat as prompts for discussion, "
                           "not verified findings.")
                for r in ai_items:
                    with st.expander(r.reason.split(" - ")[0][:80]):
                        st.write(r.reason)
                        st.caption(f"evidence: {r.rule_id.split(':', 1)[-1]}  ·  "
                                   f"{r.reference}")

            st.divider()

            # ---- what will actually change ----
            candidate = propose_upgrade(model, accepted)
            changes = diff_models(model, candidate)
            field_changes = [c for c in changes if c.field != "version"]

            st.markdown("### What will actually change")
            added_nodes = [n for n in candidate.nodes
                           if model.node_by_id(n.id) is None]
            if added_nodes:
                st.markdown("**New components added to the design:**")
                for n in added_nodes:
                    st.markdown(f"- **{n.name}** (`{n.id}`) — {n.kind.value} "
                                f"in the `{n.trust_zone}` zone")
                st.write(f"Diagram grows from {len(model.nodes)} to "
                         f"{len(candidate.nodes)} components and "
                         f"{len(model.flows)} to {len(candidate.flows)} connections.")
            if not field_changes and not added_nodes:
                st.info("Nothing selected, so the design is unchanged.")
            else:
                st.caption("Computed by comparing the before and after models — this is "
                           "what the upgrade really does, not what the rules claim.")
                st.dataframe(
                    [{"What": c.label, "Field": c.field,
                      "Before": repr(c.before), "After": repr(c.after)}
                     for c in field_changes],
                    use_container_width=True, hide_index=True,
                )

                remaining = [r for r in score_model(candidate) if not r.passed]
                st.write(f"After applying: **{len(failures)} → {len(remaining)}** "
                         f"failing checks.")

            st.session_state["_arch_candidate"] = candidate
            # Published for Person 3: threats must be generated against what
            # the user ACCEPTED, not against a fully auto-upgraded model.
            st.session_state[KEY_ACCEPTED_MODEL] = candidate

            colA, colB = st.columns([1, 3])
            with colA:
                if st.button("Save as new baseline", type="primary",
                             disabled=not field_changes):
                    st.session_state["_arch_saved_msg"] = _save(project_id, candidate)
                    # Publish immediately for Person 4's drift tab. Without
                    # this, the baseline only reaches drift once some other
                    # tab has loaded it back out of storage.
                    st.session_state[KEY_BASELINE] = candidate
            if st.session_state.get("_arch_saved_msg"):
                st.success(st.session_state["_arch_saved_msg"])

            st.download_button(
                "Download upgraded SystemModel (JSON)",
                data=json.dumps(candidate.model_dump(mode="json"), indent=2),
                file_name=f"{project_id}-upgraded-v{candidate.metadata.version}.json",
                mime="application/json",
                disabled=not field_changes,
            )

    # ================= CURRENT =================
    with tab_current:
        st.graphviz_chart(to_dot(model, title=model.metadata.title), use_container_width=True)
        st.caption("Green solid = encrypted · red dashed = unencrypted · "
                   "grey dotted = unknown · boxes are external actors, "
                   "ellipses are services, cylinders are datastores.")

    # ================= IMPROVED =================
    with tab_improved:
        candidate = st.session_state.get("_arch_candidate")
        if candidate is None:
            st.info("Select fixes on the Findings tab to see the improved design.")
        else:
            highlighted = changed_flow_ids(model, candidate)
            if not highlighted:
                st.info("No fixes selected yet — this is identical to the current design.")
            st.graphviz_chart(
                to_dot(candidate, changed_flow_ids=highlighted,
                       title=f"{candidate.metadata.title} (v{candidate.metadata.version})"),
                use_container_width=True,
            )
            st.caption("Orange thick edges are the ones this upgrade changed.")



def main() -> None:
    st.set_page_config(page_title="Architecture review", layout="wide")
    st.title("Architecture review")
    render_architecture_tab()


if __name__ == "__main__":
    main()
