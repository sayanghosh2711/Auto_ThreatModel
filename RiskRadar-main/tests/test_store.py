"""
Tests for backend/store.py (Person 5).

Covers the three cases in Person 5's Definition of Done: versions
increment, load_baseline returns the latest, and an unknown project
returns None rather than raising.
"""
import json
from pathlib import Path

import pytest

from backend import store
from schemas.system_model import SystemModel

SAMPLE_PATH = Path(__file__).parent.parent / "data" / "sample_system_model.json"


@pytest.fixture(autouse=True)
def isolated_store(tmp_path, monkeypatch):
    """Point the store at a temp dir so tests never touch data/versions."""
    monkeypatch.setattr(store, "STORE_DIR", tmp_path / "versions")


def _model(version: int = 1) -> SystemModel:
    data = json.loads(SAMPLE_PATH.read_text())
    data["metadata"]["version"] = version
    return SystemModel.model_validate(data)


def test_unknown_project_returns_none():
    """A project with no history is a normal case, not an error -
    check_for_drift() relies on this to decide it needs a first run."""
    assert store.load_baseline("a-project-nobody-has-saved-yet") is None


def test_versions_increment_and_never_overwrite():
    assert store.save_version("demo", _model(1)) == 1
    assert store.save_version("demo", _model(2)) == 2
    assert store.list_versions("demo") == [1, 2]
    # the first version must still be readable after the second save
    assert store.load_version("demo", 1).metadata.version == 1


def test_load_baseline_returns_latest():
    store.save_version("demo", _model(1))
    store.save_version("demo", _model(2))
    baseline = store.load_baseline("demo")
    assert baseline is not None
    assert baseline.metadata.version == 2


def test_round_trip_preserves_model():
    """Saving then loading must give back an equivalent SystemModel."""
    original = _model(1)
    store.save_version("demo", original)
    loaded = store.load_baseline("demo")
    assert loaded == original


def test_projects_are_isolated():
    store.save_version("demo", _model(1))
    store.save_version("demo-other", _model(1))
    assert store.list_versions("demo") == [1]
    assert store.list_versions("demo-other") == [1]


def test_unsafe_project_id_rejected():
    with pytest.raises(ValueError):
        store.save_version("../../etc/passwd", _model(1))
