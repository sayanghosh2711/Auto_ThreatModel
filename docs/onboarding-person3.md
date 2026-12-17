# Onboarding — Person 3: Threats

## The big picture, briefly

Once Person 2's upgraded architecture exists, the next question is:
what could actually go wrong with it? You generate a STRIDE-style
threat list from the upgraded `SystemModel`. Your output then drives
the entire final stage — the Checkmarx scan gets *guided* by the CWEs
you attach to each threat, which is the whole point of this project
over a generic "scan everything" SAST tool.

## Your specific task

You're implementing one function in `threats/generate.py`:

```python
def generate_threats(model: SystemModel) -> list[Threat]: ...
```

**Input:** the upgraded `SystemModel` from Person 2's stage.
**Output:** a list of `Threat` objects — `id`, `title`,
`stride_category`, `cwe`, `severity`, `affected_node_ids`.

Don't generate threats from scratch with an LLM alone — reuse existing
rule sets first, then use AI only to enrich or add anything genuinely
system-specific:

- **pytm** (OWASP) ships `threats.json` with ~100 ready-made STRIDE
  rules — this should be your primary source.
- **Threagile** has a similar YAML-defined rule engine (~40 rules) —
  good second source, especially for rules pytm doesn't cover.
- **STRIDE-GPT** (github.com/mrwadams/stride-gpt) is an existing
  open-source tool doing AI-assisted threat modeling — worth studying
  for approach, but we're explicitly trying to beat it by being
  threat-*guided* rather than generic, so don't just wrap it.
- **TM-Bench** is a benchmark for scoring threat-model quality — useful
  later for measuring how good your output actually is.

**Concrete examples**, using the shared fixture (imagine Person 2's
upgrade has already encrypted `f2`/`f3`, but the following structural
facts remain):

1. Flow `f1` (`web_client` → `gateway`) is external-facing and
   `authenticated: false`. That should produce at least a **Spoofing**
   threat on `gateway`, since an unauthenticated external caller can't
   be verified.
2. `ledger_db` stores `pii`-classified data (via flow `f3`). That
   should produce an **Information Disclosure** threat on `ledger_db`,
   plausibly tagged with a CWE like `CWE-311` (missing encryption of
   sensitive data) if encryption is still weak at rest.
3. `gateway` sits at a trust boundary between `internet` and `dmz` —
   that alone (an external-facing process) should guarantee at least
   one threat gets generated for it, per the Definition of Done below.

## Testing your function today

```python
import json
from pathlib import Path
from schemas.system_model import SystemModel
from threats.generate import generate_threats

data = json.loads(Path("data/sample_system_model.json").read_text())
model = SystemModel.model_validate(data)
threats = generate_threats(model)
for t in threats:
    print(t.stride_category, t.title, t.cwe, t.affected_node_ids)
```

You can test against the raw fixture even before Person 2's upgrade
logic exists — just know your real target is the *upgraded* model
once that's wired in.

## Environment setup (from absolute zero, Windows)

1. **VS Code**: https://code.visualstudio.com/, default install.
2. **Python 3.11+**: https://www.python.org/downloads/, check "Add
   python.exe to PATH". Verify: `python --version` (or `py --version`
   if that fails).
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
   Blocked by execution policy? Run
   `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` first.
6. **Dependencies**:
   ```powershell
   pip install -r requirements.txt
   ```
7. **VS Code extensions**: Python (Microsoft), Pylance, Checkmarx One,
   Live Share. Set the interpreter to the `.venv` one (Ctrl+Shift+P →
   "Python: Select Interpreter").
8. **Env file**:
   ```powershell
   copy .env.example .env
   ```
   You'll need `AI_PROVIDER_API_KEY` once you get to AI-enrichment —
   get the real value from the team password manager.
9. **Verify**:
   ```powershell
   pytest
   python pipeline.py
   ```
   `python pipeline.py` will currently stop at whichever of Person 1/2's
   stages isn't done yet — that's expected; test your own function
   directly (above) in the meantime.

## How we stay in sync

- Branch: `person3/short-description`, merged daily.
- Track the pipeline's stop-point moving forward — once it reaches
  your stage, that's your signal that Person 1 and 2's parts are ready
  for real integration testing against your code.
- Schema changes: propose in the channel, get an ack, update schema +
  fixture + `test_schema.py` together.
- Your `AI_PROVIDER_API_KEY` goes in `.env` only — never commit it.

## Definition of done

- `generate_threats()` returns at least one `Threat` per node that has
  an external-facing flow.
- Each `Threat` has a non-empty `cwe` where one genuinely applies (not
  every threat needs a CWE — spoofing threats sometimes don't map
  cleanly to one, and that's fine).
- Running against the sample fixture produces at least 3 threats
  without raising.

## Common pitfalls for this stage

- **Generic, unanchored threats.** A threat list that just restates
  "SQL injection possible" on every datastore regardless of the actual
  model isn't useful — tie each threat to specific flow/node
  attributes (unencrypted, unauthenticated, external-facing, pii) so
  it's clearly about *this* system.
- **STRIDE/CWE mismatch.** Some threats span more than one STRIDE
  category — pick the primary one and don't force a CWE onto threats
  that don't really have one (e.g. some Denial-of-Service or
  Repudiation threats).
- **Dangling `affected_node_ids`.** If AI enrichment invents an extra
  threat, double-check it references real node IDs from the model —
  don't let a hallucinated node ID slip through.

## Who to talk to

- **Person 2 (Architecture)** — you consume their upgraded model
  directly. Confirm their labeling/trust-zone conventions stay stable,
  since your rules match against those fields.
- **Person 4 (Drift & SAST)** — they consume your `Threat.cwe` values
  to filter the Checkmarx scan. Confirm the CWE string format you're
  using (e.g. `"CWE-311"` vs `"311"`) matches what they expect to parse.

## Relevant glossary terms

See `docs/glossary.md` — most relevant: **STRIDE**, **CWE**, **CAPEC**,
**ATT&CK**, **TM**, **TM-BOM**.
