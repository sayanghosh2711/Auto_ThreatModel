# Onboarding — Person 5: Platform

## The big picture, briefly

Everything the other four build has to actually run somewhere and be
visible to someone. You own the storage layer (persisting each
assessment as a new "version"), the orchestrator wiring in
`pipeline.py` (already sketched — you keep it correct as stages get
filled in), and the Streamlit app shell: the Overview tab and the
docked chat assistant. You're the glue — and the one whose code
touches every other person's function signature.

## Your specific task

You're implementing two functions in `backend/store.py`:

```python
def save_version(project_id: str, model: SystemModel) -> int: ...
def load_baseline(project_id: str) -> Optional[SystemModel]: ...
```

**`save_version` input:** a project id and the (upgraded) model to
persist. **Output:** the new version number.
**`load_baseline` input:** a project id. **Output:** the last approved
`SystemModel`, or `None` if nothing's been saved yet.

**Don't start with Postgres.** The brief is explicit: only build the
Postgres/jsonb version if time allows after the core pipeline works
end to end. Start with an in-memory dict or a local JSON file per
project — same function signatures, swappable later. That's the
"storage interface" the walking skeleton needs even before real
storage exists.

**Concrete examples**, using the shared fixture:

1. `save_version("demo", model)` called for the first time on a fresh
   project returns `1`. Call it again with a changed model → returns
   `2`.
2. `load_baseline("demo")` after the two calls above returns the
   *second* (most recent) model, not the first.
3. `load_baseline("a-project-nobody-has-saved-yet")` returns `None` —
   don't raise, this is a normal, expected case (`run_assessment`
   checks for it explicitly in `check_for_drift`).

You also own the **Overview tab** (a Streamlit page summarizing the
latest assessment) and the **docked chat assistant** — a simple
LiteLLM-backed chat panel that can answer questions about the current
`SystemModel`/threats/findings. Neither needs to be polished for the
POC; both need to exist and not crash.

## Testing your function today

```python
from schemas.system_model import SystemModel
from backend.store import save_version, load_baseline
import json
from pathlib import Path

data = json.loads(Path("data/sample_system_model.json").read_text())
model = SystemModel.model_validate(data)

v = save_version("demo-test", model)
print("saved as version", v)
print(load_baseline("demo-test"))
```

You don't need any other stage finished to build and test storage —
the fixture alone is a valid model to save/load.

## Environment setup (from absolute zero, Windows)

1. **VS Code**: https://code.visualstudio.com/, default install.
2. **Python 3.11+**: https://www.python.org/downloads/, check "Add
   python.exe to PATH". Verify: `python --version` (or `py --version`).
3. **Git**: https://git-scm.com/download/win, defaults. Verify:
   `git --version`.
4. **Clone**:
   ```powershell
   git clone <repo-url>
   cd td-tm-platform
   ```
   If nobody's created the repo yet, you're a reasonable person to do
   it: create an empty repo on GitHub, then from this folder:
   ```powershell
   git init
   git add .
   git commit -m "walking skeleton"
   git remote add origin <url>
   git push -u origin main
   ```
5. **Virtual environment**:
   ```powershell
   python -m venv .venv
   .venv\Scripts\Activate.ps1
   ```
   If blocked: `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`.
6. **Dependencies**:
   ```powershell
   pip install -r requirements.txt
   ```
   You'll add `streamlit` and `litellm` here once you start the UI —
   same rule as everyone: add to `requirements.txt` in the commit that
   starts using it.
7. **VS Code extensions**: Python (Microsoft), Pylance, Checkmarx One,
   Live Share.
8. **Env file**:
   ```powershell
   copy .env.example .env
   ```
   You'll need `AI_PROVIDER_API_KEY` for the chat assistant.
9. **Verify**:
   ```powershell
   pytest
   python pipeline.py
   ```
   The pipeline currently stops at Person 1's stage until they're
   done — that's fine, test your own storage functions directly
   (above) in the meantime.

## How we stay in sync

- Branch: `person5/short-description`, merged daily.
- Since you own `pipeline.py`'s wiring, you're the one most likely to
  notice if someone's function signature changed unexpectedly — flag
  it fast if `pipeline.py` stops compiling.
- Run the full pipeline daily and watch the stop-point move forward.
- Schema changes: same process as everyone — propose, ack, update
  schema + fixture + test together.

## Definition of done

- `save_version`/`load_baseline` round-trip correctly: saving a model
  and then loading it back gives you an equivalent `SystemModel`.
- Calling `save_version` twice gives two increasing version numbers;
  `load_baseline` returns the latest one.
- `load_baseline` on an unknown project returns `None`, not an error.
- `pipeline.py` runs end-to-end against the fixture without your code
  being the blocker (once the other four stages are filled in or
  falling back gracefully).
- Streamlit Overview tab renders without crashing, even with
  placeholder content.

## Common pitfalls for this stage

- **Jumping straight to Postgres.** Don't let infra setup block the
  interface — build the in-memory/file version first, prove the rest
  of the pipeline works against it, add Postgres only if time allows.
- **`project_id` collisions during dev.** If multiple people test
  against `"demo"` at the same time, you'll stomp on each other's
  saved versions — suffix with your name while developing
  (`"demo-alex"`), use the plain name for real integration checkpoints.
- **Don't rename `backend/` back to `platform/`.** It's named that way
  on purpose — `platform` would shadow Python's built-in module of the
  same name and cause confusing import errors.

## Who to talk to

- **Everyone.** You own the orchestrator that calls every other
  person's functions, so a signature change anywhere is something you
  need to know about immediately.
- **Person 4 (Drift & SAST)** specifically — confirm exactly when a
  new baseline should be considered "approved" and saved (only after a
  fully successful run, or also on partial/degraded runs?).

## Relevant glossary terms

See `docs/glossary.md` — most relevant: **baseline**, **SystemModel/IR**,
**TM-BOM**.
