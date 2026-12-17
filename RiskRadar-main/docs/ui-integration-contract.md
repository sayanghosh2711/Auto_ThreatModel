# UI integration contract

**Written by:** Person 2 (Architecture)
**For:** Person 5 (Platform), and everyone building a UI tab

One page. If all five of us follow this, the tabs assemble on day 9
instead of needing a rewrite.

---

## 1. Each person exposes ONE function, not a whole app

Person 5's `app.py` should be about twenty lines. Everyone else provides
a single render function that draws their tab into whatever container
it's called inside:

| Person | Module | Function | Status |
|---|---|---|---|
| 1 | `ingestion/ui.py` | `render_ingestion_tab()` | to do |
| 2 | `architecture/ui.py` | `render_architecture_tab()` | **done** |
| 3 | `threats/ui.py` | `render_threats_tab()` | to do |
| 4 | `drift/ui.py` | `render_drift_tab()` | to do |
| 5 | `app.py` | the shell | to do |

Person 5's shell then looks like:

```python
import streamlit as st

st.set_page_config(page_title="RiskRadar", layout="wide")
tabs = st.tabs(["Overview", "Upload", "Architecture", "Threats", "Code findings"])

with tabs[2]:
    from architecture.ui import render_architecture_tab
    render_architecture_tab()
```

Each render function still runs standalone for its owner
(`streamlit run architecture/ui.py`), so nobody is blocked waiting for
the shell to exist.

---

## 2. Tabs hand work to each other through `st.session_state`

Streamlit re-runs the whole script on every click, so ordinary variables
don't survive. `st.session_state` is a dictionary that does. These are
the agreed keys — **don't rename them without telling everyone**:

| Key | Type | Written by | Read by |
|---|---|---|---|
| `current_model` | `SystemModel` | Person 1 | Person 2 |
| `rule_results` | `list[RuleResult]` | Person 2 | Person 2, 5 |
| `accepted_model` | `SystemModel` | Person 2 | **Person 3**, Person 5 |
| `threats` | `list[Threat]` | Person 3 | Person 4 |
| `findings` | `list[Finding]` | Person 4 | Person 5 |
| `baseline` | `SystemModel` | Person 5 | Person 4 |

The architecture tab already reads `current_model` and writes
`rule_results` and `accepted_model`.

---

## 3. Every tab must survive its input not existing yet

Assume the stage before yours hasn't run. Show a message, don't crash:

```python
model = st.session_state.get("accepted_model")
if model is None:
    st.info("Waiting for the architecture review — run that tab first.")
    return
```

The architecture tab goes one step further: if `current_model` is
missing, malformed, or `None`, it falls back to the shared fixture and
keeps working. It accepts a `SystemModel`, a plain dict, or a JSON
string, so Person 1 doesn't have to match an exact shape. All six of
those cases are tested.

---

## 4. Person 3: read `accepted_model`, not the auto-upgraded model

**This is the one that will silently produce wrong output if we get it
wrong.**

`pipeline.py` applies *every* fix automatically. The UI lets a human
untick fixes they don't want. Those two produce different models.

If Person 3 generates threats from the fully auto-upgraded model, they
are describing a design the user explicitly rejected. So in the UI path,
threats must come from `st.session_state["accepted_model"]`.

Practical consequence for Person 5: **the demo cannot be one "Run
everything" button.** It has to pause after the architecture tab for the
human to accept fixes, then continue. Worth deciding how that's shown —
a "Continue to threats" button is probably enough.

---

## 5. Wrap each stage so one failure doesn't kill the demo

```python
with tabs[4]:
    try:
        from drift.ui import render_drift_tab
        render_drift_tab()
    except Exception as exc:
        st.warning(f"Code findings unavailable: {exc}")
```

If Checkmarx auth fails on stage, that tab degrades to a warning and the
other four keep working. This is the graceful-degradation rule from the
project brief, applied to the UI.

---

## 6. Build the empty shell now, not on day 8

Person 5 should create `app.py` today with five tabs that all say "not
built yet", and everyone drops their function in as they finish. Same
reasoning as the walking skeleton: connect first, fill in later. An app
assembled for the first time on day 9 is an app debugged for the first
time on day 9.

---

## Quick checklist for Person 5

- [ ] `app.py` with five tabs exists and runs, even if four say "not built yet"
- [ ] Architecture tab wired in (2 lines — it's ready now)
- [ ] Session-state key names agreed in the team channel
- [ ] Each tab wrapped in try/except
- [ ] A "Continue to threats" step after the accept screen, not a single Run button
- [ ] `save_version()` implemented, or knowingly left as the local-file fallback
