"""
Owned by: Person 5 (Platform)

The RiskRadar UI shell. Run with:

    streamlit run app.py

Built to docs/ui-integration-contract.md: five tabs, each one a single
render function owned by whoever owns that stage. This file owns the
layout and the failure handling - nothing else. Tab content belongs to
its owner, so adding a feature to the Threats tab means editing
threats/ui.py, never this file.

Every tab is wrapped (section 5 of the contract): if one stage throws -
Checkmarx auth fails, a stage isn't built yet - that tab degrades to a
message and the other four keep working. A demo where one section shows
placeholder text is fine; a demo that crashes is not.

Note there is no separate "Improved design" tab: Person 2's
render_architecture_tab() shows the current model and the proposed
upgrade together, since accepting fixes is what produces the upgrade.
"""
from __future__ import annotations

import base64

import streamlit as st

st.set_page_config(page_title="RiskRadar", layout="wide")

# Inline SVG, base64'd into a data URI. Kept in this file rather than as an
# assets/ file so app.py stays self-contained - one file to copy, and no
# broken image if someone runs the app from a different working directory.
_LOGO_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">
  <defs>
    <linearGradient id="sweep" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#6B34FC" stop-opacity="0.95"/>
      <stop offset="100%" stop-color="#6B34FC" stop-opacity="0"/>
    </linearGradient>
  </defs>
  <circle cx="32" cy="32" r="30" fill="#121185"/>
  <circle cx="32" cy="32" r="22.5" fill="none" stroke="#3E3DB0" stroke-width="1.5"/>
  <circle cx="32" cy="32" r="15" fill="none" stroke="#3E3DB0" stroke-width="1.5"/>
  <path d="M32 32 L32 2 A30 30 0 0 1 59 17 Z" fill="url(#sweep)"/>
  <line x1="32" y1="32" x2="32" y2="2" stroke="#6B34FC" stroke-width="2.5" stroke-linecap="round"/>
  <path d="M32 18 L44 22.8 v9.4 c0 7.8 -5.3 13.2 -12 15.6 c-6.7 -2.4 -12 -7.8 -12 -15.6 v-9.4 Z"
        fill="#6B34FC"/>
  <path d="M26.4 32.8 l4 4 l7.6 -8.2" fill="none" stroke="#EFEDFF"
        stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/>
</svg>"""

_LOGO_URI = "data:image/svg+xml;base64," + base64.b64encode(
    _LOGO_SVG.encode("utf-8")
).decode("ascii")


def _render_header() -> None:
    """Logo, wordmark and tagline as one aligned block."""
    st.markdown(
        f"""
        <div style="display:flex;align-items:flex-start;gap:16px;margin-bottom:4px;">
          <img src="{_LOGO_URI}" width="60" height="60" alt="RiskRadar logo"
               style="margin-top:-6px;"/>
          <div style="line-height:1.2;">
            <div style="font-size:2.7rem;font-weight:800;letter-spacing:-0.03em;
                        color:#121185;">
              RiskRadar
            </div>
            <div style="display:inline-block;margin-top:6px;padding:4px 12px;
                        background:#EFEDFF;border-radius:6px;
                        border-left:4px solid #6B34FC;
                        font-style:italic;font-size:1.02rem;font-weight:600;
                        color:#6B34FC;letter-spacing:0.01em;">
              Shift Beyond Left. Secure by Design.
            </div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.caption("Architecture review, threat modelling, and threat-guided code scanning.")


def _safe(label: str, render) -> None:
    """Render one tab, converting any failure into a visible message
    instead of a stack trace that takes the whole app down."""
    try:
        render()
    except NotImplementedError as exc:
        st.info(f"{label} isn't built yet.\n\n{exc}")
    except ImportError as exc:
        st.warning(f"{label} can't load: {exc}")
    except Exception as exc:  # noqa: BLE001 - deliberate catch-all for the demo
        st.warning(f"{label} unavailable: {exc}")
        with st.expander("Details"):
            st.exception(exc)


def _refresh_baseline() -> None:
    """Load the last saved version out of storage and publish it as
    st.session_state["baseline"], which Person 4's drift tab diffs against.

    Done here, once per rerun, rather than inside any one tab, because the
    drift tab must see a baseline no matter which tabs the user has
    visited. Person 2's save button also sets this key directly for the
    immediate case; this covers everything else - reopening the app,
    switching project id, or going straight to Code findings.

    The project id comes from the "project_id" widget in the Architecture
    sidebar. On the very first run that widget hasn't rendered yet, so it
    falls back to "demo" - harmless, since there's no baseline to show
    before anything has been saved.
    """
    project_id = st.session_state.get("project_id") or "demo"
    try:
        from backend.store import load_baseline
        baseline = load_baseline(project_id)
    except Exception:  # noqa: BLE001 - never let storage break the UI
        return
    if baseline is not None:
        st.session_state["baseline"] = baseline
    else:
        # Clear a stale baseline when switching to a project that has none,
        # so drift doesn't silently diff against the previous project's.
        st.session_state.pop("baseline", None)


def main() -> None:
    _render_header()

    with st.sidebar:
        st.header("Assistant")
        from backend.ui import render_chat_assistant
        _safe("The assistant", render_chat_assistant)

    _refresh_baseline()

    tabs = st.tabs(["Overview", "Upload", "Architecture", "Threats", "Code findings"])

    with tabs[0]:
        from backend.ui import render_overview_tab
        _safe("Overview", render_overview_tab)

    with tabs[1]:
        from ingestion.ui import render_ingestion_tab
        _safe("Upload", render_ingestion_tab)

    with tabs[2]:
        from architecture.ui import render_architecture_tab
        _safe("Architecture", render_architecture_tab)

    with tabs[3]:
        from threats.ui import render_threats_tab
        _safe("Threats", render_threats_tab)

    with tabs[4]:
        from drift.ui import render_drift_tab
        _safe("Code findings", render_drift_tab)


if __name__ == "__main__":
    main()
