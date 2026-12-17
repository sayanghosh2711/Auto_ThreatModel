"""
Owned by: Person 5 (Platform)

Version storage for assessed SystemModels.

Deliberately NOT Postgres yet. The brief says build the real database
only if time allows after the core pipeline works end to end, so this is
the file-backed stand-in behind the same two function signatures. When
Postgres lands (one row per version, model in a jsonb column), only this
file changes - nothing else in the repo has to.

Why files and not an in-memory dict: `python pipeline.py` and
`streamlit run app.py` are separate processes, and Person 4's drift check
needs to load a baseline that Person 2's tab saved in a different run. An
in-memory dict is empty at every process start, which would make
load_baseline() always return None outside a single session.

Layout on disk:

    data/versions/<project_id>/v1.json
    data/versions/<project_id>/v2.json   <- load_baseline() returns this

One file per version, never overwritten, so history is preserved.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Optional

from schemas.system_model import SystemModel

STORE_DIR = Path(__file__).resolve().parent.parent / "data" / "versions"

# project_id ends up in a filesystem path, so refuse anything that could
# escape the store directory ("../../etc") or break on Windows.
_SAFE_PROJECT_ID = re.compile(r"^[A-Za-z0-9._-]+$")


def _project_dir(project_id: str) -> Path:
    if not _SAFE_PROJECT_ID.match(project_id or ""):
        raise ValueError(
            f"Unsafe project_id {project_id!r}: use letters, digits, dot, dash, underscore only."
        )
    return STORE_DIR / project_id


def _existing_versions(project_id: str) -> list[int]:
    """Version numbers already on disk for this project, ascending."""
    directory = _project_dir(project_id)
    if not directory.is_dir():
        return []
    versions = []
    for path in directory.glob("v*.json"):
        try:
            versions.append(int(path.stem[1:]))
        except ValueError:
            continue  # ignore stray files that aren't vN.json
    return sorted(versions)


def save_version(project_id: str, model: SystemModel) -> int:
    """Persist a new version of a SystemModel, return its version number.

    Always appends: the returned number is one higher than the highest
    version already stored for this project, starting at 1. Existing
    versions are never modified or replaced.
    """
    directory = _project_dir(project_id)
    directory.mkdir(parents=True, exist_ok=True)

    existing = _existing_versions(project_id)
    version = (existing[-1] if existing else 0) + 1

    # model_dump_json() is pydantic v2's serializer - it handles the
    # NodeKind enum and Optional fields correctly, which json.dumps()
    # on the raw object would not.
    (directory / f"v{version}.json").write_text(
        model.model_dump_json(indent=2), encoding="utf-8"
    )
    return version


def load_baseline(project_id: str) -> Optional[SystemModel]:
    """Load the last approved version for a project, or None if there isn't one yet.

    Returning None is a normal, expected outcome, not an error -
    pipeline.check_for_drift() relies on it to decide that an initial
    assessment is needed. Never raises for a project that simply has no
    history.
    """
    versions = _existing_versions(project_id)
    if not versions:
        return None

    path = _project_dir(project_id) / f"v{versions[-1]}.json"
    try:
        return SystemModel.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        # A corrupt or hand-edited file shouldn't take down the pipeline or
        # the UI; treat it as "no usable baseline" and say so on the console.
        print(f"[store] Could not read {path}: {exc}")
        return None


def list_versions(project_id: str) -> list[int]:
    """All stored version numbers for a project, ascending. Used by the
    Overview tab to show history; not part of the pipeline contract."""
    return _existing_versions(project_id)


def load_version(project_id: str, version: int) -> Optional[SystemModel]:
    """Load one specific version, or None if it doesn't exist."""
    path = _project_dir(project_id) / f"v{version}.json"
    if not path.is_file():
        return None
    try:
        return SystemModel.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"[store] Could not read {path}: {exc}")
        return None
