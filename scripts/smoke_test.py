"""
End-to-end smoke test. Run before the dry run and before any demo:

    python scripts/smoke_test.py

Exercises every stage against the shared fixture, in the same order
pipeline.py does, and reports where things stand. Unlike `pytest`, which
tests each stage in isolation, this proves the stages actually fit
together - which is the thing that breaks on integration day.

Exit code is 0 if every REQUIRED stage passed, 1 otherwise, so it can be
wired into CI later. Stages that are allowed to degrade (the Checkmarx
scan, which falls back to placeholder findings without a configured CLI)
are reported as WARN and do not fail the run.

Nothing here writes to a real project id: storage checks use
"smoke-test-<random>" and clean up after themselves, so running this
never disturbs the demo's saved baseline.
"""
from __future__ import annotations

import json
import shutil
import sys
import traceback
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

PASS, WARN, FAIL = "PASS", "WARN", "FAIL"
results: list[tuple[str, str, str]] = []   # (stage, status, detail)


def record(stage: str, status: str, detail: str = "") -> None:
    icon = {PASS: "[ok]  ", WARN: "[warn]", FAIL: "[FAIL]"}[status]
    print(f"{icon} {stage}" + (f" - {detail}" if detail else ""))
    results.append((stage, status, detail))


def fail(stage: str, exc: Exception) -> None:
    record(stage, FAIL, f"{type(exc).__name__}: {exc}")
    print("        " + traceback.format_exc().replace("\n", "\n        ").rstrip())


def main() -> int:
    print("=" * 70)
    print("RiskRadar end-to-end smoke test")
    print("=" * 70)

    # --- 0. Shared contract ------------------------------------------------
    try:
        from schemas.system_model import SystemModel
        fixture_path = REPO_ROOT / "data" / "sample_system_model.json"
        fixture = SystemModel.model_validate(json.loads(fixture_path.read_text()))
        record("0. Schema + fixture", PASS,
               f"{len(fixture.nodes)} nodes, {len(fixture.flows)} flows")
    except Exception as exc:
        fail("0. Schema + fixture", exc)
        print("\nThe shared contract itself is broken - nothing else can run.")
        return 1

    # --- 1. Ingestion (Person 1) -------------------------------------------
    # Both parsers are checked because the drawio and Mermaid paths share no
    # code; one working says nothing about the other.
    model = fixture
    for label, parser_name, sample in [
        ("drawio", "parse_drawio", "sample_diagram.drawio"),
        ("mermaid", "parse_mermaid", "sample_diagram.mmd"),
    ]:
        try:
            from ingestion import extract
            parser = getattr(extract, parser_name)
            parsed = parser(str(REPO_ROOT / "data" / sample))
            node_ids = {n.id for n in parsed.nodes}
            dangling = [f.id for f in parsed.flows
                        if f.source not in node_ids or f.target not in node_ids]
            if dangling:
                record(f"1. Ingestion ({label})", FAIL,
                       f"flows reference missing nodes: {dangling}")
            else:
                record(f"1. Ingestion ({label})", PASS,
                       f"{len(parsed.nodes)} nodes, {len(parsed.flows)} flows")
                if label == "drawio":
                    model = parsed   # feed the real parse downstream
        except Exception as exc:
            fail(f"1. Ingestion ({label})", exc)

    # --- 2. Architecture scoring (Person 2) --------------------------------
    failed_rules = []
    try:
        from architecture.score import propose_upgrade, score_model
        rule_results = score_model(model)
        failed_rules = [r for r in rule_results if not r.passed]
        if not rule_results:
            record("2. Architecture scoring", FAIL, "no rules ran at all")
        else:
            record("2. Architecture scoring", PASS,
                   f"{len(rule_results)} checks, {len(failed_rules)} failed")
    except Exception as exc:
        fail("2. Architecture scoring", exc)
        rule_results = []

    # --- 3. Upgrade proposal (Person 2) ------------------------------------
    upgraded = model
    try:
        upgraded = propose_upgrade(model, failed_rules)
        # The input must not be mutated: drift comparison depends on having a
        # real "before" and "after".
        if upgraded is model:
            record("3. Upgrade proposal", FAIL, "returned the same object, not a copy")
        else:
            remaining = [r for r in score_model(upgraded) if not r.passed]
            fixed = len(failed_rules) - len(remaining)
            record("3. Upgrade proposal", PASS,
                   f"{fixed} of {len(failed_rules)} failures resolved")
    except Exception as exc:
        fail("3. Upgrade proposal", exc)

    # --- 4. Threat generation (Person 3) -----------------------------------
    threats = []
    try:
        from threats.generate import generate_threats
        threats = generate_threats(upgraded)
        categories = {t.stride_category for t in threats}
        with_cwe = sum(1 for t in threats if t.cwe)
        if len(threats) < 3:
            record("4. Threat generation", FAIL,
                   f"only {len(threats)} threat(s); definition of done says 3+")
        else:
            record("4. Threat generation", PASS,
                   f"{len(threats)} threats, {len(categories)} STRIDE categories, "
                   f"{with_cwe} with a CWE")
    except Exception as exc:
        fail("4. Threat generation", exc)

    # --- 5. Guided scan (Person 4) -----------------------------------------
    # Allowed to degrade: without a configured `cx` CLI this returns
    # placeholder findings. That is the designed behaviour, not a failure.
    try:
        from drift.compare import run_checkmarx_scan
        findings = run_checkmarx_scan(str(REPO_ROOT), threats)
        placeholder = any(f.id.startswith("placeholder-") for f in findings)
        if placeholder:
            record("5. Guided Checkmarx scan", WARN,
                   f"{len(findings)} PLACEHOLDER finding(s) - no live scan ran")
        else:
            record("5. Guided Checkmarx scan", PASS, f"{len(findings)} live finding(s)")
        orphans = [f.id for f in findings if f.threat_id not in {t.id for t in threats}]
        if orphans:
            record("5b. Findings link to threats", FAIL, f"unknown threat_id: {orphans}")
        else:
            record("5b. Findings link to threats", PASS)
    except Exception as exc:
        fail("5. Guided Checkmarx scan", exc)

    # --- 6. Storage round trip (Person 5) ----------------------------------
    project_id = f"smoke-test-{uuid.uuid4().hex[:6]}"
    try:
        from backend import store
        from backend.store import load_baseline, save_version

        if load_baseline(project_id) is not None:
            record("6. Storage", FAIL, "fresh project should have no baseline")
        else:
            v1 = save_version(project_id, model)
            v2 = save_version(project_id, upgraded)
            loaded = load_baseline(project_id)
            if (v1, v2) != (1, 2):
                record("6. Storage", FAIL, f"versions should be 1 then 2, got {v1} then {v2}")
            elif loaded is None:
                record("6. Storage", FAIL, "saved two versions but loaded None")
            elif loaded != upgraded:
                record("6. Storage", FAIL, "load_baseline did not return the latest version")
            else:
                record("6. Storage", PASS, "v1, v2 saved; latest loaded back intact")
        shutil.rmtree(store.STORE_DIR / project_id, ignore_errors=True)
    except Exception as exc:
        fail("6. Storage", exc)

    # --- 7. Drift detection (Person 4) -------------------------------------
    try:
        from drift.compare import diff_models
        same = diff_models(model, model)
        if same.changed:
            record("7. Drift (identical)", FAIL, "reported drift against itself")
        else:
            record("7. Drift (identical)", PASS, "no drift, as expected")

        trimmed = model.model_copy(deep=True)
        dropped = trimmed.nodes.pop().id
        trimmed.flows = [f for f in trimmed.flows
                         if f.source != dropped and f.target != dropped]
        changed = diff_models(model, trimmed)
        if changed.changed and dropped in changed.removed_nodes:
            record("7b. Drift (node removed)", PASS, f"detected removal of '{dropped}'")
        else:
            record("7b. Drift (node removed)", FAIL,
                   f"did not report '{dropped}' as removed")
    except Exception as exc:
        fail("7. Drift detection", exc)

    # --- 8. UI wiring (Person 5) -------------------------------------------
    # Import-only: confirms app.py's five imports resolve. Does not render,
    # since Streamlit needs a running server.
    for module_path, func_name in [
        ("backend.ui", "render_overview_tab"),
        ("backend.ui", "render_chat_assistant"),
        ("ingestion.ui", "render_ingestion_tab"),
        ("architecture.ui", "render_architecture_tab"),
        ("threats.ui", "render_threats_tab"),
        ("drift.ui", "render_drift_tab"),
    ]:
        try:
            module = __import__(module_path, fromlist=[func_name])
            if callable(getattr(module, func_name)):
                record(f"8. UI {module_path}.{func_name}", PASS)
            else:
                record(f"8. UI {module_path}.{func_name}", FAIL, "not callable")
        except Exception as exc:
            fail(f"8. UI {module_path}.{func_name}", exc)

    # --- summary -----------------------------------------------------------
    print("\n" + "=" * 70)
    failures = [r for r in results if r[1] == FAIL]
    warnings = [r for r in results if r[1] == WARN]
    print(f"{len(results) - len(failures) - len(warnings)} passed, "
          f"{len(warnings)} degraded, {len(failures)} failed")

    if warnings:
        print("\nDegraded (expected without full setup):")
        for stage, _, detail in warnings:
            print(f"  - {stage}: {detail}")

    if failures:
        print("\nFAILURES - fix these before demoing:")
        for stage, _, detail in failures:
            print(f"  - {stage}: {detail}")
        print("=" * 70)
        return 1

    print("\nEvery required stage passed. The pipeline runs end to end.")
    print("=" * 70)
    return 0


if __name__ == "__main__":
    sys.exit(main())
