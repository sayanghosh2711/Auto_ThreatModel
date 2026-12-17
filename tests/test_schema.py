import json
from pathlib import Path

from schemas.system_model import SystemModel

SAMPLE_PATH = Path(__file__).parent.parent / "data" / "sample_system_model.json"


def test_sample_loads():
    data = json.loads(SAMPLE_PATH.read_text())
    model = SystemModel.model_validate(data)
    assert len(model.nodes) == 4
    assert model.node_by_id("gateway") is not None


def test_flow_references_exist():
    data = json.loads(SAMPLE_PATH.read_text())
    model = SystemModel.model_validate(data)
    node_ids = {n.id for n in model.nodes}
    for flow in model.flows:
        assert flow.source in node_ids
        assert flow.target in node_ids
