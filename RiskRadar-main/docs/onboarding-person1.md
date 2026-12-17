# Onboarding — Person 1: Ingestion

## The big picture, briefly

A customer uploads a diagram of their system (a "TD"). Before anything
else can happen — scoring the architecture, generating threats,
running a scan — that diagram has to become a **SystemModel**: the
one shared JSON shape everyone else's code understands. That's your
job. You're the very first stage in the loop: nothing downstream can
run until your output exists, so your code is on the critical path
every single time the pipeline runs.

## Your specific task

You're implementing three functions in `ingestion/extract.py`:

```python
def parse_drawio(file_path: str) -> SystemModel: ...
def parse_mermaid(file_path: str) -> SystemModel: ...
def extract_from_image(image_path: str) -> SystemModel: ...
```

**Input:** a file path — a `.drawio` XML export, a Mermaid flowchart
text file, or an image (screenshot/photo of a diagram).

**Output:** a `SystemModel` object (see `schemas/system_model.py`) —
specifically, a fully populated `nodes` list, `flows` list, and ideally
`trust_boundaries`, wrapped in `metadata` (with `source` set to
`"manual-upload"` for drawio/mermaid, `"ai-vision"` for the image path).

**Concrete examples**, using the shared fixture
(`data/sample_system_model.json`) as your target shape:

1. If you feed `parse_drawio` a `.drawio` file containing 4 boxes
   ("Web client", "API gateway", "Auth service", "Ledger DB") and 3
   arrows between them, the correct output is functionally identical
   to the fixture: 4 `Node`s (with the right `kind` — the web client
   is `external`, the two services are `process`, the DB is
   `datastore`) and 3 `Flow`s with `source`/`target` pointing at the
   right node `id`s.
2. If an arrow in the diagram is labeled "HTTPS", that should become
   `protocol="HTTPS"` and `encrypted=True` on the corresponding `Flow`
   — don't leave `encrypted=None` when the diagram tells you the
   answer.
3. For `extract_from_image`, take a screenshot of the same diagram
   the fixture represents, run it through a vision model (via
   LiteLLM, hosted model first), and check that you get the same 4
   nodes back — not 3, not 5. Node count drift here is the #1 failure
   mode (see Pitfalls).

## Testing your function today (don't wait for pipeline.py to work)

You don't need anyone else's code finished to test your own. Run this
directly:

```python
from ingestion.extract import parse_drawio

model = parse_drawio("path/to/your/test/diagram.drawio")
print(model.model_dump_json(indent=2))
```

`pipeline.py` calls your function *first*, so it won't get further
than your stage until you've implemented it — that's expected, and
it's also why your progress unblocks everyone else's integration
testing fastest.

## Environment setup (from absolute zero, Windows)

1. **Install VS Code**: go to https://code.visualstudio.com/, download
   the Windows installer, run it with default options.
2. **Install Python 3.11+**: download from
   https://www.python.org/downloads/. During install, **check "Add
   python.exe to PATH"** — this is the most common thing people miss.
   Verify in PowerShell:
   ```powershell
   python --version
   ```
   If PowerShell says it can't find `python` or opens the Microsoft
   Store, the PATH checkbox was missed — reinstall, or try `py --version`
   instead.
3. **Install Git**: download from https://git-scm.com/download/win,
   default options. Verify:
   ```powershell
   git --version
   ```
4. **Clone the repo**:
   ```powershell
   git clone <repo-url>
   cd td-tm-platform
   ```
5. **Create and activate a virtual environment**:
   ```powershell
   python -m venv .venv
   .venv\Scripts\Activate.ps1
   ```
   If you see "running scripts is disabled on this system", run
   `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` and
   try again. You'll know it worked when your prompt starts with
   `(.venv)`.
6. **Install dependencies**:
   ```powershell
   pip install -r requirements.txt
   ```
7. **Install VS Code extensions** (Ctrl+Shift+X in VS Code, search each):
   Python (Microsoft), Pylance, Checkmarx One (`ast-vscode-extension`),
   Live Share. Then open the repo folder in VS Code and set the
   interpreter: Ctrl+Shift+P → "Python: Select Interpreter" → pick the
   one inside `.venv`.
8. **Copy `.env.example` to `.env`**:
   ```powershell
   copy .env.example .env
   ```
   For `extract_from_image` you'll eventually configure the `P1_VISION_*`
   vars (backend, model, API base/key — see the comments in `.env.example`
   and `ingestion/vision_backend.py`). Default is `mock`, which needs no
   key at all, so you can develop everything else first. If you switch to
   `openai_compatible`, get the real key from the team password manager.
9. **Verify**:
   ```powershell
   pytest
   python pipeline.py
   ```
   `pytest` should pass (2 green tests). `python pipeline.py` should
   print the demo output, then stop — right away, at your own
   `NotImplementedError`, since you're the first real stage.

## How we stay in sync

- Branch naming: `person1/short-description`, merged into `main` daily.
- Run `python pipeline.py` yourself once a day against the fixture —
  once your functions are filled in, watch that the pipeline gets
  *further*, not less far, each day.
- If you need to change `schemas/system_model.py` (e.g. add a field
  you need for image extraction), post it in the team channel first,
  get a quick ack, then update the schema + fixture + `test_schema.py`
  together in one commit.
- Secrets (your AI provider key) go in `.env`, never in a commit or
  chat message.

## Definition of done

- `parse_drawio` and `parse_mermaid` return a valid `SystemModel` for
  at least 2 sample diagrams, including one that reconstructs the
  shared fixture.
- `extract_from_image` returns a valid `SystemModel` for a screenshot
  of the fixture's diagram, with the correct node count.
- None of the three functions raise on well-formed input.
- Output validates against the schema (i.e. `SystemModel.model_validate()`
  doesn't error) every time.

## Common pitfalls for this stage

- **Vision-model hallucination.** AI vision models will confidently
  invent nodes or flows that aren't in the image, or merge two boxes
  into one. Cross-check the node count against what's visually
  countable, and consider asking the model to only report elements
  it's highly confident about.
- **drawio's internal IDs vs. labels.** `.drawio` XML has its own
  internal cell IDs — don't confuse those with the human-readable
  `name` field; generate your own short `id`s (e.g. `gateway`) rather
  than reusing drawio's opaque ones.
- **Mermaid arrow direction ambiguity.** `-->` vs `---` vs `-.->` all
  mean slightly different things — make sure `source`/`target` end up
  the right way round.
- **Swimlanes / nested trust zones.** Diagrams with visual "zones" or
  swimlanes need to map cleanly into `trust_boundaries` — don't drop
  that information even though it's a separate field from `nodes`.

## Who to talk to

- **Person 2 (Architecture)** consumes your `SystemModel` output
  directly. Confirm your `trust_zone` naming (e.g. "internet", "dmz",
  "internal") matches what their rules expect *before* you both build
  against different assumptions.
- **Person 4 (Drift & SAST)** will eventually swap Code2DFD in for
  your `parse_drawio` inside `check_for_drift()` in `pipeline.py` — the
  shape Code2DFD produces needs to line up with what you produce, so
  loop them in if your output shape shifts.

## Relevant glossary terms

See `docs/glossary.md` for full definitions — the ones that matter
most for your stage: **TD**, **DFD**, **SystemModel/IR**, **trust
boundary**.
