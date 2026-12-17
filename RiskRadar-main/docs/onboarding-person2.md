# Onboarding — Person 2: Architecture

## The big picture, briefly

Once a diagram becomes a `SystemModel`, someone has to judge whether
the architecture it describes is actually *good* — and if it isn't,
propose a fixed version. That's you: the second stage in the loop, and
the one whose output (the "upgraded" model) is what the threat model
in stage 4 actually gets generated against. Everything downstream of
you assumes the model has already been improved.

## Your specific task

You're implementing two functions in `architecture/score.py`:

```python
def score_model(model: SystemModel) -> list[RuleResult]: ...
def propose_upgrade(model: SystemModel, failed_rules: list[RuleResult]) -> SystemModel: ...
```

**Input to `score_model`:** a `SystemModel` (e.g. the shared fixture).
**Output:** a list of `RuleResult(rule_id, passed, reason)` — one per
rule you check, not just the failures.

**Input to `propose_upgrade`:** the same model, plus the failed
`RuleResult`s. **Output:** a new `SystemModel` with those specific
problems fixed.

Reuse an existing rule set rather than inventing one from scratch —
**microSecEnD** (on Zenodo) gives you 17 hand-annotated real-world
microservice diagrams, each with 17 best-practice checks and a
"fixed" version showing what the corrected diagram looks like for
each violation. Use that as your rule catalogue and your test data.
OWASP ASVS is a good secondary reference for wording rule rationales.

**Concrete examples**, using the shared fixture:

1. Flow `f2` (`gateway` → `auth_svc`) has `encrypted: false` on an
   *internal* connection. A rule like
   `internal-flows-should-be-encrypted` should fail here, with a
   `reason` that names flow `f2` specifically — not a generic message.
2. Flow `f3` (`gateway` → `ledger_db`) carries `data_classification:
   "pii"` over an unencrypted, unauthenticated-looking connection.
   That should trip at least one rule too, likely with higher
   severity given the PII classification.
3. `propose_upgrade`, given those two failures, should return a model
   where `f2` and `f3` now have `encrypted: true` (and a sensible
   `protocol`, e.g. `"HTTPS"` or `"mTLS"`) — and critically, **running
   `score_model` again on the upgraded model should show those specific
   rules now passing.** That round-trip is what "the upgrade actually
   worked" means.

## Testing your function today

```python
import json
from pathlib import Path
from schemas.system_model import SystemModel
from architecture.score import score_model

data = json.loads(Path("data/sample_system_model.json").read_text())
model = SystemModel.model_validate(data)
results = score_model(model)
for r in results:
    print(r.rule_id, r.passed, r.reason)
```

You don't need Person 1's parser finished — the fixture already gives
you a valid `SystemModel` to develop against directly.

## Environment setup (from absolute zero, Windows)

1. **VS Code**: https://code.visualstudio.com/ → download → install
   with defaults.
2. **Python 3.11+**: https://www.python.org/downloads/ — check "Add
   python.exe to PATH" during install. Verify:
   ```powershell
   python --version
   ```
   If that fails, try `py --version`, or reinstall and make sure the
   PATH checkbox was ticked.
3. **Git**: https://git-scm.com/download/win, defaults. Verify:
   ```powershell
   git --version
   ```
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
   If PowerShell blocks the script: `Set-ExecutionPolicy -Scope Process
   -ExecutionPolicy Bypass`, then retry. Prompt should show `(.venv)`.
6. **Install dependencies**:
   ```powershell
   pip install -r requirements.txt
   ```
7. **VS Code extensions** (Ctrl+Shift+X): Python (Microsoft), Pylance,
   Checkmarx One, Live Share. Open the repo folder, then Ctrl+Shift+P →
   "Python: Select Interpreter" → choose the `.venv` one.
8. **Env file**:
   ```powershell
   copy .env.example .env
   ```
   You likely won't need real secrets for this stage — it's pure rule
   logic against the `SystemModel`, no external API calls.
9. **Verify**:
   ```powershell
   pytest
   python pipeline.py
   ```
   `pytest` passes. `python pipeline.py` will currently stop at
   **Person 1's** stage (ingestion runs first) until they've filled
   theirs in — that's normal, and it's why you test your own function
   directly (above) rather than waiting on the full pipeline.

## How we stay in sync

- Branch: `person2/short-description`, merged daily.
- Watch `python pipeline.py`'s stop-point move forward each day as
  Person 1 (and then you) fill things in.
- Schema changes: propose in the team channel first, get an ack,
  update schema + fixture + `test_schema.py` together.
- No secrets needed for this stage, but if that changes, same rule:
  `.env` only, never committed.

## Definition of done

- `score_model` returns a `RuleResult` for every rule you check
  (passes and failures both), and against the fixture, correctly
  flags at least the two unencrypted-flow issues above.
- `propose_upgrade` returns a valid `SystemModel` (still passes
  `test_flow_references_exist` — don't leave a flow pointing at a
  node you removed) where the previously-failed rules now pass when
  re-scored.
- Neither function raises on the shared fixture.

## Common pitfalls for this stage

- **Rules too tightly fit to microSecEnD's exact examples.** A rule
  that only works because it happens to match the sample company's
  naming won't generalize. Write rules against structural properties
  (kind, trust_zone, encrypted, data_classification), not literal
  string matches on names.
- **Dangling references after an upgrade.** If your upgrade logic
  removes or renames a node, double check every `Flow.source` /
  `Flow.target` still points at something that exists — this isn't
  enforced automatically by Pydantic, only caught by
  `tests/test_schema.py`'s `test_flow_references_exist`.
- **Non-idempotent upgrades.** If you run `propose_upgrade` and then
  `score_model` again, the fixed rules should pass. If they don't,
  the "upgrade" isn't actually fixing what it claims to.

## Who to talk to

- **Person 1 (Ingestion)** produces what you score — confirm
  `trust_zone` values and `kind` usage are consistent with what your
  rules expect.
- **Person 3 (Threats)** consumes *your* upgraded model directly.
  Check with them before changing field usage or trust-zone naming,
  since their threat rules will key off the same fields.
- **Person 4 (Drift)** needs to know what "meaningful drift" means
  from an architecture standpoint — loop them in if your rule
  categories would help define that threshold.

## Relevant glossary terms

See `docs/glossary.md` — most relevant to you: **baseline**, **trust
boundary**, **SystemModel/IR**.
