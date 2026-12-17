"""
Tests for diff_models(), covering the three cases in Person 4's
Definition of Done: no drift, an addition, and a removal.
"""
import json
from pathlib import Path

from schemas.system_model import SystemModel
from drift.compare import diff_models

SAMPLE_PATH = Path(__file__).parent.parent / "data" / "sample_system_model.json"


def _load_fixture() -> dict:
    """Load the shared fixture as a plain dict so each test can freely
    modify a copy of it without touching the real file on disk."""
    return json.loads(SAMPLE_PATH.read_text())


def test_no_drift_when_identical():
    """Baseline case: comparing a model against an unmodified copy of
    itself should report no changes at all. This is the common case in
    real usage - most drift checks find nothing has changed."""
    data = _load_fixture()
    baseline = SystemModel.model_validate(data)
    current = SystemModel.model_validate(data)

    result = diff_models(baseline, current)

    assert result.changed is False
    assert result.added_nodes == []
    assert result.removed_nodes == []
    assert result.added_flows == []
    assert result.removed_flows == []


def test_detects_added_node_and_flow():
    """Simulates a new service being introduced: one new node ('cache')
    and one new flow into it. Confirms diff_models() catches additions
    and only additions - nothing should show up as removed."""
    data = _load_fixture()
    baseline = SystemModel.model_validate(data)

    modified = json.loads(json.dumps(data))  # deep copy, so we don't mutate `data`
    modified["nodes"].append(
        {"id": "cache", "name": "Session cache", "kind": "datastore", "trust_zone": "internal"}
    )
    modified["flows"].append(
        {"id": "f4", "source": "gateway", "target": "cache", "protocol": "TCP",
         "encrypted": False, "authenticated": True, "data_classification": "internal"}
    )
    current = SystemModel.model_validate(modified)

    result = diff_models(baseline, current)

    assert result.changed is True
    assert result.added_nodes == ["cache"]
    assert result.added_flows == ["f4"]
    assert result.removed_nodes == []
    assert result.removed_flows == []


def test_detects_removed_node_and_flow():
    """Simulates a service being decommissioned: 'ledger_db' and its
    inbound flow 'f3' are removed. Mirror image of the added-node test
    above - confirms removals are caught and additions stay empty."""
    data = _load_fixture()
    baseline = SystemModel.model_validate(data)

    modified = json.loads(json.dumps(data))  # deep copy
    modified["nodes"] = [n for n in modified["nodes"] if n["id"] != "ledger_db"]
    modified["flows"] = [f for f in modified["flows"] if f["id"] != "f3"]
    current = SystemModel.model_validate(modified)

    result = diff_models(baseline, current)

    assert result.changed is True
    assert result.removed_nodes == ["ledger_db"]
    assert result.removed_flows == ["f3"]
    assert result.added_nodes == []
    assert result.added_flows == []