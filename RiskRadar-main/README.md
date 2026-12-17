# TD/TM Platform — Architecture & Security Review POC

A 10-day proof-of-concept for a tool that reviews a system's technical
diagram (TD), scores its architecture, proposes an upgrade, generates a
STRIDE-style threat model (TM) from that upgrade, and runs a Checkmarx
scan guided by the threats found — automatically re-running whenever
the diagram or the code drifts from the last approved baseline.

Everything hangs off one shared shape, the **SystemModel** (see
`schemas/system_model.py`). Every stage reads and writes that shape,
which is what lets five people build independently without needing to
understand each other's internals.

If any of this is unfamiliar territory (git, Python environments,
etc.), start with your own doc in `docs/` — they assume nothing.

## Who owns what

| Person | Role | Folder | UI tab |
|---|---|---|---|
| 1 | Ingestion | `ingestion/` | Upload + "confirm what we read" |
| 2 | Architecture | `architecture/` | Architecture + Improved-design |
| 3 | Threats | `threats/` | Threats |
| 4 | Drift & SAST | `drift/` | Code findings (also owns the drift re-trigger logic) |
| 5 | Platform | `backend/` | Overview + chat assistant |

Your own onboarding doc is `docs/onboarding-person<N>.md`.

## Setup (short version — full version in your onboarding doc)

All team laptops are Windows. Commands below are PowerShell.

```powershell
git clone <repo-url>
cd td-tm-platform
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
# fill in .env with real values (see "Secrets" below)
pytest
python pipeline.py
```

`pytest` should pass. `python pipeline.py` should print the demo output,
then stop with a `NotImplementedError` — that's expected on day 1, and
the stopping point should move further down the pipeline as each stage
gets built.

> **No repo yet?** If nobody has created it on GitHub yet, one person
> should: create an empty GitHub repo, then from this folder run
> `git init`, `git add .`, `git commit -m "walking skeleton"`,
> `git remote add origin <url>`, `git push -u origin main`. Everyone
> else then just clones it.

## Running the pipeline demo

```powershell
python pipeline.py
```

This loads the shared fixture (`data/sample_system_model.json`),
proves the schema works, then runs the real pipeline — which will halt
at whichever stage hasn't been implemented yet.

## Running the tests

```powershell
pytest
```

`tests/test_schema.py` validates the shared fixture against the
Pydantic schema. This runs automatically on every push via GitHub
Actions (`.github/workflows/ci.yml`) — if your change breaks the
schema, you'll know within minutes, not at the end of the week.

## How we stay in sync

- **Short-lived branches.** A new small branch per day's work
  (`yourname/short-description`), merged into `main` as soon as it's
  done — not one branch per person for the whole 10 days.
- **One shared fixture.** Everyone builds and tests against
  `data/sample_system_model.json`. Don't invent your own test data —
  code that's only met made-up data has never actually met anyone
  else's code.
- **Run the whole pipeline daily.** `python pipeline.py` against the
  shared fixture. Early on it'll fail at whatever isn't built yet —
  that's fine. If the failure point ever moves *backward*, something
  that used to work just broke.
- **Schema changes go through a process.** Propose the change in the
  team chat before writing it, get a quick thumbs-up, then update the
  schema, the fixture, and `tests/test_schema.py` in the *same commit*.
- **Schema tie-breaker:** `[TBD — decide as a group on Day 1]`. Pick
  whoever breaks a tie if two people disagree with no time to debate.
- **Secrets** go in `.env` (never committed — see `.gitignore`).
  Real values (Checkmarx API key, AI provider key) are shared once
  through a password manager, never pasted in chat or committed.
  Checkmarx note: the team's Checkmarx One key is still being
  requested; in the meantime, whoever's working on `drift/compare.py`
  can use a personal Checkmarx key locally so they're not blocked —
  just don't commit it, and swap in the shared team key once it lands.

## Repo structure

```
td-tm-platform/
├── README.md
├── requirements.txt
├── .gitignore
├── .env.example
├── .github/workflows/ci.yml
├── pipeline.py
├── schemas/system_model.py       # the shared contract — everyone reads/writes this
├── ingestion/extract.py          # Person 1
├── architecture/score.py         # Person 2
├── threats/generate.py           # Person 3
├── drift/compare.py              # Person 4
├── backend/store.py              # Person 5
├── data/sample_system_model.json # the one shared test fixture
├── tests/test_schema.py
└── docs/                         # onboarding docs + glossary + FAQ + checklist
```

## More detail

- **Your role's onboarding doc:** `docs/onboarding-person<N>.md`
- **Glossary** (TD, TM, STRIDE, CWE, etc.): `docs/glossary.md`
- **Contribution conventions:** `CONTRIBUTING.md`
- **Troubleshooting:** `docs/faq.md`
- **Day-by-day checklist:** `docs/checklist.md`
