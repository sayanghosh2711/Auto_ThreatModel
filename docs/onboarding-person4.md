# Onboarding — Person 4: Drift & SAST

## The big picture, briefly

This project isn't a one-shot pipeline — it's a loop. Every time the
code changes, we need to know whether the system's *actual*
architecture has drifted from what was last reviewed, and if it has,
the whole assessment needs to re-run automatically. You own that
decision (`diff_models`) and the final scan stage that it feeds into
(`run_checkmarx_scan`), guided by Person 3's threat list rather than
scanning everything blindly.

## Your specific task

You're implementing two functions in `drift/compare.py`, **and** you
own the re-trigger logic in `pipeline.py`'s `check_for_drift()`:

```python
def diff_models(baseline: SystemModel, current: SystemModel) -> DriftResult: ...
def run_checkmarx_scan(repo_path: str, threats: list[Threat]) -> list[Finding]: ...
```

**`diff_models` input:** two `SystemModel`s — the last approved
baseline, and a freshly extracted "as-built" model. **Output:** a
`DriftResult` (changed, added/removed nodes, added/removed flows).

**`run_checkmarx_scan` input:** a repo path and Person 3's `Threat`
list. **Output:** a list of `Finding`s, each referencing the
`threat_id` it relates to.

For the "as-built" side, use **Code2DFD**
(github.com/tuhh-softsec/code2DFD) — it extracts a security-annotated
DFD straight from microservice source code, which is what makes the
drift comparison meaningful (comparing the diagram against what the
code *actually* does, not just against an older diagram). For the
scan itself, use the **Checkmarx One** `cx` CLI or REST API — auth via
API key/OAuth token, output is SARIF-compatible.

**Concrete examples**, using the shared fixture:

1. `baseline` = the fixture as-is. `current` = the fixture plus a new
   `cache` node and a flow into it. `diff_models` should return
   `changed=True`, `added_nodes=["cache"]`, and the new flow's id in
   `added_flows`.
2. `baseline` = the fixture. `current` = the fixture with `ledger_db`
   removed (and its flow `f3` gone too). Result: `changed=True`,
   `removed_nodes=["ledger_db"]`, `removed_flows=["f3"]`.
3. `baseline` and `current` identical → `changed=False`, all four
   list fields empty. This is the "no drift, do nothing" case — get
   this one right first, since it's what most runs will actually be.
4. For `run_checkmarx_scan`: given a `Threat` with `cwe="CWE-311"`,
   filter (or at least tag) findings that match that CWE, and wrap
   each into a `Finding` with `threat_id` set to that threat's `id` —
   this is the "guided" part that differentiates us from a plain scan.

## Testing your function today

```python
import json
from pathlib import Path
from schemas.system_model import SystemModel
from drift.compare import diff_models

data = json.loads(Path("data/sample_system_model.json").read_text())
baseline = SystemModel.model_validate(data)

# make a small change to test drift detection
modified = data.copy()
modified["nodes"] = modified["nodes"] + [
    {"id": "cache", "name": "Session cache", "kind": "datastore", "trust_zone": "internal"}
]
current = SystemModel.model_validate(modified)

result = diff_models(baseline, current)
print(result)
```

You can build and test `diff_models` fully against the fixture alone —
no dependency on Person 1–3's stages. `run_checkmarx_scan` needs a
real (or personal) Checkmarx key to test end-to-end; see setup step 8.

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
   You'll likely add `networkx` here for the graph diff, and whatever
   Checkmarx CLI wrapper you end up using — add it to
   `requirements.txt` in the same commit you start using it.
7. **VS Code extensions**: Python (Microsoft), Pylance, **Checkmarx
   One** (this one matters most for your stage — gives inline scan
   results), Live Share.
8. **Env file and Checkmarx access**:
   ```powershell
   copy .env.example .env
   ```
   The team's shared Checkmarx One key is still being requested. In
   the meantime, use your **personal** Checkmarx key locally in `.env`
   so you're not blocked — just don't commit it, and swap in the team
   key the moment it lands (update `.env` only, never `.env.example`).
9. **Verify**:
   ```powershell
   pytest
   python pipeline.py
   ```
   The full pipeline will stop before reaching you until Persons 1–3
   are done — test `diff_models` directly against the fixture in the
   meantime (see above).

## How we stay in sync

- Branch: `person4/short-description`, merged daily.
- You own re-running the demo of `check_for_drift()` at checkpoints —
  it's the clearest way to show the "loop" actually looping.
- Schema changes: propose in the channel, get an ack, update schema +
  fixture + `test_schema.py` together.
- Checkmarx keys: personal key now, team key later — either way, `.env`
  only, never committed, never pasted in chat.

## Definition of done

- `diff_models` correctly detects added/removed nodes and flows on at
  least 2 hand-modified copies of the fixture, and correctly returns
  `changed=False` when two models are identical.
- `run_checkmarx_scan` authenticates successfully (personal key is
  fine for now) and returns `Finding` objects for a trivial test repo
  — even if CWE-based filtering isn't smart yet, return *something*
  rather than nothing (graceful degradation).

## Common pitfalls for this stage

- **Checkmarx incremental scans reusing a stale scan configuration.**
  If a scan seems to ignore new settings, check whether it silently
  reused a previous scan's config — you may need to force a full scan
  rather than an incremental one while iterating.
- **ID-based vs. name-based diffing.** Two diagrams describing the
  same logical system might use different node `id`s. Decide early
  whether your diff is ID-based (simpler, but brittle across
  re-extractions) or name-based (more robust, but ambiguous with
  duplicate names) — and document the choice so Person 1/5 know what
  to expect.
- **Code2DFD's output shape ≠ your schema.** Code2DFD has its own
  output format — you'll need an adapter that maps it into our
  `SystemModel` shape, the same way Person 1's parsers do.

## Who to talk to

- **Person 1 (Ingestion)** — eventually you'll swap Code2DFD's output
  in for `parse_drawio()` inside `check_for_drift()`. Coordinate the
  adapter shape with them.
- **Person 3 (Threats)** — you depend on their `Threat.cwe` format for
  filtering. Confirm the exact string format before building your
  filter logic around it.
- **Person 5 (Platform)** — you call `load_baseline()`/`save_version()`
  indirectly through the pipeline; confirm with them exactly when a
  new baseline should be considered "approved" (only after a full
  successful run, or also on partial ones?).

## Relevant glossary terms

See `docs/glossary.md` — most relevant: **drift**, **baseline**,
**CWE**, **SAST**.
