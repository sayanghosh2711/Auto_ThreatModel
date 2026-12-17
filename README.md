# RiskRadar

RiskRadar is a Python-based architecture analysis, threat modeling, and drift-detection project with a web/API frontend and ingestion pipeline. The archive includes modular packages for system ingestion, architecture evaluation, threat generation, drift comparison, persistence, and automated testing.

## Project Structure

* `app.py` — Main application entry point
* `pipeline.py` — End-to-end processing pipeline orchestration
* `requirements.txt` — Python dependencies
* `.env.example` — Environment configuration template
* `CONTRIBUTING.md` — Contribution guidelines
* `.github/workflows/ci.yml` — Continuous integration workflow
* `architecture/` — Architecture rules, AI review, scoring, transforms, rendering, and UI modules
* `backend/` — Storage backend (`store.py`) and backend UI (`ui.py`)
* `drift/` — Architecture/model comparison (`compare.py`) and drift UI (`ui.py`)
* `ingestion/` — Extraction, confidence scoring, draft storage, vision backend, UI, and `service/main.py`
* `schemas/` — System model schema definitions (`system_model.py`)
* `threats/` — Threat generation (`generate.py`) and threats UI (`ui.py`)
* `frontend/` — Static web client (`index.html`, `app.js`, `style.css`)
* `data/` — Sample diagrams (`.drawio`, `.mmd`) and sample system/legacy design JSON files
* `docs/` — Checklists, FAQ, glossary, onboarding guides, schema proposals, and UI contracts
* `scripts/smoke_test.py` — Smoke test script
* `tests/` — Unit tests for architecture, drift, schema, and store modules[cite: 1]

## Getting Started

Exact setup commands, CLI flags, and environment variable names are inside the repository files rather than the archive listing.

1. Unpack `RiskRadar-main.zip` and inspect `README.md`, `CONTRIBUTING.md`, and `.env.example`.
2. Create a Python virtual environment and install dependencies from `requirements.txt`.
3. Copy `.env.example` to `.env` and populate required configuration values.
4. Review `docs/checklist.md` or `docs/day9-dry-run-checklist.md` for environment and service startup details[cite: 1].

## Testing & Verification

* Run the unit test suite under `tests/` (`test_architecture.py`, `test_drift.py`, `test_schema.py`, `test_store.py`).
* Run `scripts/smoke_test.py` to verify end-to-end behavior.
* Check `.github/workflows/ci.yml` for the CI checks configured for pull requests[cite: 1].

## Documentation

* `docs/faq.md` and `docs/glossary.md` — Common questions and domain terms
* `docs/onboarding-person1.md` through `docs/onboarding-person5.md` — Role-based onboarding guides
* `docs/schema-extension-proposal.md` — Planned schema changes
* `docs/ui-integration-contract.md` — Frontend/backend integration expectations[cite: 1]
