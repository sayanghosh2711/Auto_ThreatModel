"""
Owned by: Person 1 (Ingestion)

File-based storage for draft / confirmed SystemModel documents, used by the
ingestion service's confirm-and-correct screen (see ingestion/service/).

This is intentionally simple - JSON files on disk, one per project/version -
because this service is meant to run standalone for development and
demoing. It's a separate, lower-stakes store from backend/store.py (Person
5's official baseline persistence): a "draft" here is raw/unreviewed output
a human hasn't signed off on yet, only promoted to a real baseline (via
backend.store.save_version) once someone confirms it through this service.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from schemas.system_model import SystemModel

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("P1_DATA_DIR", BASE_DIR / "data" / "ingestion_drafts"))


def _version_dir(project_id: str, version: int) -> Path:
    d = DATA_DIR / project_id / f"v{version}"
    d.mkdir(parents=True, exist_ok=True)
    return d


def save_draft(project_id: str, version: int, model: SystemModel) -> SystemModel:
    path = _version_dir(project_id, version) / "draft.json"
    path.write_text(model.model_dump_json(indent=2))
    return model


def load_draft(project_id: str, version: int) -> Optional[SystemModel]:
    path = _version_dir(project_id, version) / "draft.json"
    if not path.exists():
        return None
    return SystemModel.model_validate_json(path.read_text())


def save_confirmed(project_id: str, version: int, model: SystemModel) -> SystemModel:
    path = _version_dir(project_id, version) / "confirmed.json"
    path.write_text(model.model_dump_json(indent=2))
    return model


def load_confirmed(project_id: str, version: int) -> Optional[SystemModel]:
    path = _version_dir(project_id, version) / "confirmed.json"
    if not path.exists():
        return None
    return SystemModel.model_validate_json(path.read_text())


def list_projects() -> list[dict]:
    if not DATA_DIR.exists():
        return []
    out = []
    for project_dir in sorted(DATA_DIR.iterdir()):
        if not project_dir.is_dir():
            continue
        versions = sorted(
            (v.name for v in project_dir.iterdir() if v.is_dir()),
            key=lambda name: int(name.lstrip("v")) if name.lstrip("v").isdigit() else 0,
        )
        out.append({"project_id": project_dir.name, "versions": versions})
    return out
