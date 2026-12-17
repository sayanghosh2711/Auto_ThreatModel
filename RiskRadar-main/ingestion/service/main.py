"""
Owned by: Person 1 (Ingestion)

Standalone Flask service wrapping extract.py so a human can upload a
diagram, review anything low-confidence, correct it, and confirm it - all
in terms of this repo's actual shared contract, schemas/system_model.py.
There is no separate ingestion schema here: /schema below serves
SystemModel's own JSON Schema (via pydantic's model_json_schema()), and
every request/response body on this service is a SystemModel document.

Routes:
  GET  /health
  GET  /schema                                     SystemModel's JSON Schema
  POST /ingest/drawio          multipart file upload -> draft SystemModel
  POST /ingest/mermaid         {"text": "..."} or file upload -> draft SystemModel
  POST /ingest/image           multipart file upload -> draft SystemModel (vision backend)
  GET  /projects
  GET  /projects/<pid>/versions/<v>/draft
  POST /projects/<pid>/versions/<v>/confirm         body = corrected SystemModel JSON
  GET  /projects/<pid>/versions/<v>/confirmed

Run with: python -m ingestion.service.main
Frontend (confirm & correct screen) is served from / and /static/*.
"""
import tempfile
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory
from pydantic import ValidationError

from ingestion import draft_storage
from ingestion.confidence import build_review_queue, get_confidence_threshold
from ingestion.extract import (
    _extract_from_image_impl,
    _parse_drawio_impl,
    _parse_mermaid_impl,
)
from ingestion.vision_backend import VisionBackendError
from schemas.system_model import SystemModel

FRONTEND_DIR = Path(__file__).resolve().parent.parent.parent / "frontend"

app = Flask(__name__, static_folder=None)


def _draft_response(model: SystemModel, confidence: dict, project_id: str, version: int, meta: dict) -> dict:
    draft_storage.save_draft(project_id, version, model)
    return {
        "system_model": model.model_dump(mode="json"),
        "confidence": confidence,  # {"nodes": {id: score}, "flows": {id: score}} - full map, not just flagged ones
        "review_queue": build_review_queue(model, confidence),
        "meta": meta,
    }


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/schema")
def get_schema():
    """SystemModel's own JSON Schema - there's no separate hand-maintained
    schema file to keep in sync; schemas/system_model.py IS the contract."""
    return jsonify(SystemModel.model_json_schema())


@app.post("/ingest/drawio")
def ingest_drawio():
    project_id = request.args.get("project_id", "demo")
    version = int(request.args.get("version", "1"))

    if "file" not in request.files:
        return jsonify({"error": "expected multipart field 'file'"}), 400
    file = request.files["file"]

    with tempfile.NamedTemporaryFile(suffix=".drawio", delete=False) as tmp:
        file.save(tmp.name)
        tmp_path = tmp.name
    try:
        model, confidence = _parse_drawio_impl(tmp_path)
    except Exception as e:
        return jsonify({"error": f"drawio parse failed: {e}"}), 422
    finally:
        Path(tmp_path).unlink(missing_ok=True)

    return jsonify(_draft_response(model, confidence, project_id, version, {"source_filename": file.filename}))


@app.post("/ingest/mermaid")
def ingest_mermaid():
    project_id = request.args.get("project_id", "demo")
    version = int(request.args.get("version", "1"))

    if "file" in request.files:
        text = request.files["file"].read().decode("utf-8")
        filename = request.files["file"].filename
    else:
        payload = request.get_json(silent=True) or {}
        text = payload.get("text", "")
        filename = "inline.mmd"

    if not text.strip():
        return jsonify({"error": "no mermaid text provided (expected file upload or {'text': ...})"}), 400

    with tempfile.NamedTemporaryFile(suffix=".mmd", mode="w", delete=False) as tmp:
        tmp.write(text)
        tmp_path = tmp.name
    try:
        model, confidence = _parse_mermaid_impl(tmp_path)
    except Exception as e:
        return jsonify({"error": f"mermaid parse failed: {e}"}), 422
    finally:
        Path(tmp_path).unlink(missing_ok=True)

    return jsonify(_draft_response(model, confidence, project_id, version, {"source_filename": filename}))


@app.post("/ingest/image")
def ingest_image():
    project_id = request.args.get("project_id", "demo")
    version = int(request.args.get("version", "1"))

    if "file" not in request.files:
        return jsonify({"error": "expected multipart field 'file'"}), 400
    file = request.files["file"]

    with tempfile.NamedTemporaryFile(suffix=Path(file.filename).suffix or ".png", delete=False) as tmp:
        file.save(tmp.name)
        tmp_path = tmp.name

    try:
        model, confidence = _extract_from_image_impl(tmp_path)
    except VisionBackendError as e:
        return jsonify({"error": str(e)}), 502
    finally:
        Path(tmp_path).unlink(missing_ok=True)

    return jsonify(_draft_response(model, confidence, project_id, version, {"source_filename": file.filename}))


@app.get("/projects")
def list_projects():
    return jsonify(draft_storage.list_projects())


@app.get("/projects/<project_id>/versions/<int:version>/draft")
def get_draft(project_id, version):
    model = draft_storage.load_draft(project_id, version)
    if model is None:
        return jsonify({"error": "not found"}), 404
    return jsonify({
        "system_model": model.model_dump(mode="json"),
        # Confidence isn't persisted alongside the draft (SystemModel has no
        # field for it) - once a draft is saved, review status lives only in
        # the frontend session until confirm. Re-run the ingest to see it again.
        "confidence_threshold": get_confidence_threshold(),
    })


@app.post("/projects/<project_id>/versions/<int:version>/confirm")
def confirm_version(project_id, version):
    body = request.get_json(silent=True)
    if body is None:
        return jsonify({"error": "expected a JSON body containing a SystemModel document"}), 400

    try:
        model = SystemModel.model_validate(body)
    except ValidationError as e:
        return jsonify({"error": "document failed SystemModel validation", "details": e.errors()}), 422

    draft_storage.save_confirmed(project_id, version, model)
    return jsonify({"system_model": model.model_dump(mode="json"), "status": "confirmed"})


@app.get("/projects/<project_id>/versions/<int:version>/confirmed")
def get_confirmed(project_id, version):
    model = draft_storage.load_confirmed(project_id, version)
    if model is None:
        return jsonify({"error": "not found"}), 404
    return jsonify({"system_model": model.model_dump(mode="json")})


# --- Frontend (confirm & correct screen) -----------------------------------

@app.get("/")
def index():
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.get("/<path:filename>")
def static_files(filename):
    return send_from_directory(FRONTEND_DIR, filename)


if __name__ == "__main__":
    import os
    from pathlib import Path

    from dotenv import find_dotenv

    host = os.environ.get("P1_HOST", "127.0.0.1")
    port = int(os.environ.get("P1_PORT", "5001"))
    backend = os.environ.get("P1_VISION_BACKEND", "mock")

    env_path = find_dotenv(usecwd=True)
    print(f"Person 1 ingestion service starting on http://{host}:{port}")
    print(f".env file: {env_path or '(none found - using built-in defaults / real env vars only)'}")
    print(f"Vision backend: {backend}"
          + (" (extract_from_image will return the same canned demo output every time - "
             "set P1_VISION_BACKEND in .env to 'ollama' or 'openai_compatible' for real extraction)"
             if backend == "mock" else f" (model: {os.environ.get('P1_VISION_MODEL', 'qwen2.5vl:7b')})"))
    app.run(host=host, port=port, debug=os.environ.get("P1_DEBUG", "true").lower() == "true")
