"""
The orchestrator: this is the loop from the project brief, in code.
Run directly with `python pipeline.py`.

demo_load_sample() succeeds today, proving the schema and fixture work
before any stage is implemented. run_assessment() is the real pipeline
and will stop at the first stage that hasn't been filled in yet — as
stages get implemented, the stop point should move forward.
"""
import json
from pathlib import Path

from ingestion.extract import parse_drawio
from architecture.score import score_model, propose_upgrade
from threats.generate import generate_threats
from drift.compare import diff_models, run_checkmarx_scan
from backend.store import save_version, load_baseline
from schemas.system_model import SystemModel


def demo_load_sample() -> None:
    data = json.loads(Path("data/sample_system_model.json").read_text())
    model = SystemModel.model_validate(data)
    print(f"Loaded '{model.metadata.title}' - {len(model.nodes)} nodes, {len(model.flows)} flows")
    for node in model.nodes:
        print(f"  - {node.id}: {node.name} ({node.kind})")


def run_assessment(diagram_path: str, repo_path: str, project_id: str = "demo") -> None:
    print(f"[1/6] Reading diagram: {diagram_path}")
    model = parse_drawio(diagram_path)

    print("[2/6] Scoring architecture")
    rule_results = score_model(model)
    failed = [r for r in rule_results if not r.passed]
    print(f"      {len(failed)} rule(s) failed")

    print("[3/6] Proposing upgrade")
    upgraded_model = propose_upgrade(model, failed)

    print("[4/6] Generating threats")
    threats = generate_threats(upgraded_model)
    print(f"      {len(threats)} threat(s) generated")

    print("[5/6] Running guided Checkmarx scan")
    findings = run_checkmarx_scan(repo_path, threats)
    print(f"      {len(findings)} finding(s)")

    print("[6/6] Saving new baseline")
    version = save_version(project_id, upgraded_model)
    print(f"      Saved as version {version}")


def check_for_drift(repo_path: str, project_id: str = "demo") -> None:
    """Called on a schedule or a git webhook. Re-runs the loop if the code has moved."""
    baseline = load_baseline(project_id)
    if baseline is None:
        print("No baseline yet - run an initial assessment first.")
        return

    # TODO (Person 1 + 4): swap this for the Code2DFD-derived model of repo_path
    current = parse_drawio(repo_path)
    result = diff_models(baseline, current)
    if result.changed:
        print("Drift detected - re-running the full assessment")
        run_assessment(diagram_path=repo_path, repo_path=repo_path, project_id=project_id)
    else:
        print("No drift - baseline still valid")


if __name__ == "__main__":
    demo_load_sample()
    print()
    print("Now trying the full pipeline (will stop at the first unfilled stage):")
    try:
        # Note: this is a real .drawio file, not data/sample_system_model.json -
        # that JSON fixture is pre-parsed SystemModel output for demo_load_sample()
        # above; parse_drawio() (called inside run_assessment) needs actual
        # drawio XML as input. Both represent the same "Payments platform"
        # diagram, so the printed node/flow counts should match.
        run_assessment("data/sample_diagram.drawio", repo_path=".")
    except NotImplementedError as e:
        print(f"Stopped as expected: {e}")
