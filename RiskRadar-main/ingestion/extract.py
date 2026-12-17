"""
Owned by: Person 1 (Ingestion)

Turns a diagram - a file or an image - into a SystemModel.

    parse_drawio(file_path)         .drawio XML export -> SystemModel
    parse_mermaid(file_path)        Mermaid flowchart text file -> SystemModel
    extract_from_image(image_path)  screenshot/photo of a diagram -> SystemModel

Ported from the standalone person1_ingestion_service prototype (Flask app +
its own elements/connections schema, 27 unit tests, manually tested
end-to-end) into this repo's shared contract (schemas/system_model.py).
The prototype's parsing logic (style/shape classification, HTML label
cleanup, tolerant XML parsing, pluggable vision backends) is preserved;
its output is now mapped onto Node/Flow/TrustBoundary instead of its own
elements/connections/extraction-metadata shape, since schemas/system_model.py
is the one shape every other stage in this repo reads and writes.

Don't change these function signatures without updating the team, since
pipeline.py and the other stages call them by name.
"""
from __future__ import annotations

import re
from html import unescape
from pathlib import Path
from typing import Optional

from schemas.system_model import (
    Flow,
    Metadata,
    Node,
    NodeKind,
    SystemModel,
    TrustBoundary,
)

from ingestion.vision_backend import VisionBackendError, get_backend  # noqa: F401  (re-exported)

try:
    from lxml import etree as _lxml_etree
except ImportError:  # pragma: no cover - lxml is in requirements.txt, but degrade gracefully
    _lxml_etree = None
    import xml.etree.ElementTree as _stdlib_etree

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

_EXTERNAL_KEYWORDS = [
    "client", "browser", "user", "customer", "external", "third-party",
    "third party", "mobile app", "partner", "end user", "attacker",
]
_DATASTORE_KEYWORDS = [
    "db", "database", "datastore", "data store", "store", "cache", "queue",
    "ledger", "repository", "repo", "bucket", "s3", "warehouse", "table",
    "blob", "file store",
]

# Prototype's element-type enum -> this repo's NodeKind. "actor" (a human)
# and "external_entity" (a third-party system) both map to EXTERNAL, since
# SystemModel's NodeKind only distinguishes external/process/datastore.
_PROTOTYPE_TYPE_TO_KIND = {
    "process": NodeKind.PROCESS,
    "datastore": NodeKind.DATASTORE,
    "external_entity": NodeKind.EXTERNAL,
    "actor": NodeKind.EXTERNAL,
}

_PROTOCOL_ENCRYPTION = {
    "https": True, "tls": True, "ssl": True, "wss": True, "grpc-tls": True,
    "sftp": True, "ssh": True,
    "http": False, "ftp": False, "tcp": False, "udp": False,
    "grpc": None, "amqp": None,
}
_PROTOCOL_CANONICAL = {
    "https": "HTTPS", "http": "HTTP", "tls": "TLS", "ssl": "SSL", "wss": "WSS",
    "sftp": "SFTP", "ssh": "SSH", "tcp": "TCP", "udp": "UDP", "grpc": "gRPC",
    "grpc-tls": "gRPC", "amqp": "AMQP",
}


def _slugify(name: str) -> str:
    """Turn a human-readable label into a short id, e.g. 'API gateway' -> 'api_gateway'."""
    slug = re.sub(r"[^a-z0-9]+", "_", name.strip().lower()).strip("_")
    return slug or "node"


def _unique_id(base_id: str, used_ids: set[str]) -> str:
    if base_id not in used_ids:
        return base_id
    counter = 2
    while f"{base_id}_{counter}" in used_ids:
        counter += 1
    return f"{base_id}_{counter}"


def _contains_keyword(name: str, keywords: list[str]) -> bool:
    lowered = name.lower()
    return any(re.search(rf"\b{re.escape(kw)}\b", lowered) for kw in keywords)


def _infer_kind(name: str) -> NodeKind:
    if _contains_keyword(name, _DATASTORE_KEYWORDS):
        return NodeKind.DATASTORE
    if _contains_keyword(name, _EXTERNAL_KEYWORDS):
        return NodeKind.EXTERNAL
    return NodeKind.PROCESS


def _detect_protocol_and_encryption(label: str) -> tuple[Optional[str], Optional[bool]]:
    if not label:
        return None, None
    lowered = label.lower()
    for token, encrypted in _PROTOCOL_ENCRYPTION.items():
        if re.search(rf"\b{re.escape(token)}\b", lowered):
            return _PROTOCOL_CANONICAL.get(token, token.upper()), encrypted
    return None, None


def _build_trust_boundaries(nodes: list[Node]) -> list[TrustBoundary]:
    zones: dict[str, list[str]] = {}
    for node in nodes:
        zones.setdefault(node.trust_zone, []).append(node.id)
    return [
        TrustBoundary(id=_slugify(zone_name), name=zone_name, node_ids=node_ids)
        for zone_name, node_ids in zones.items()
    ]


def _strip_html_label(raw_value: Optional[str]) -> str:
    """drawio/mermaid labels are frequently HTML fragments, e.g. '<b>Web App</b>'."""
    if raw_value is None:
        return ""
    text = unescape(raw_value)
    text = re.sub(r"<br\s*/?>", " ", text, flags=re.IGNORECASE)
    text = re.sub(r"<[^>]+>", "", text)
    return text.strip()


def _title_from_path(file_path: str) -> str:
    return Path(file_path).stem.replace("_", " ").replace("-", " ").strip() or "Untitled diagram"


# ---------------------------------------------------------------------------
# parse_drawio
# ---------------------------------------------------------------------------

# style substring -> element kind. Order matters: first match wins.
# drawio can't tell us a shape's *semantic* type - only its visual style -
# so this is a heuristic, same as the standalone prototype it's ported from.
_STYLE_RULES: list[tuple[str, NodeKind]] = [
    (r"shape=cylinder", NodeKind.DATASTORE),
    (r"cylinder", NodeKind.DATASTORE),
    (r"shape=actor", NodeKind.EXTERNAL),
    (r"actor", NodeKind.EXTERNAL),
    (r"shape=cloud", NodeKind.EXTERNAL),
    (r"cloud", NodeKind.EXTERNAL),
]


def _classify_style(style: str, name: str) -> NodeKind:
    """Prefer an explicit shape style if it tells us something; otherwise fall
    back to keyword-matching the label (handles the common case of a plain
    rectangle labeled 'Ledger DB' with no distinguishing style at all)."""
    style_lower = (style or "").lower()
    for pattern, kind in _STYLE_RULES:
        if re.search(pattern, style_lower):
            return kind
    return _infer_kind(name)


def _iter_mxcells(file_path: str, page_name: Optional[str] = None) -> tuple[list, Optional[str]]:
    """Parse a .drawio file and return (cells, chosen_page_name) for a single
    page, tolerating minor malformed XML the way real-world drawio exports
    sometimes have.

    .drawio files can contain multiple pages (<diagram> elements) - e.g. a
    DFD page, a separate process-flow-diagram page, an attack-tree page.
    Only one page is the actual system diagram; grabbing every <mxCell> in
    the whole file silently merges unrelated pages into one bogus model. So:
    a single page -> use it. Multiple pages, no page_name given -> prefer
    one whose name looks like a data-flow diagram ('DFD', 'data flow'),
    otherwise fall back to the first page (and print a note so it's not
    silently wrong). page_name lets a caller pick explicitly.
    """
    raw = Path(file_path).read_bytes()
    if _lxml_etree is not None:
        parser = _lxml_etree.XMLParser(recover=True)
        root = _lxml_etree.fromstring(raw, parser=parser)
    else:
        try:
            root = _stdlib_etree.fromstring(raw)
        except _stdlib_etree.ParseError:
            root = None
    if root is None:
        raise ValueError(
            f"{file_path} could not be parsed as XML at all (is this actually "
            "a .drawio file, and not e.g. a .json/.mmd file passed in by "
            "mistake?)."
        )

    diagrams = root.findall(".//diagram")
    scope, chosen_name = root, None
    if len(diagrams) == 1:
        scope, chosen_name = diagrams[0], diagrams[0].get("name")
    elif len(diagrams) > 1:
        if page_name:
            match = next(
                (d for d in diagrams if (d.get("name") or "").strip().lower() == page_name.strip().lower()),
                None,
            )
            if match is None:
                available = ", ".join(repr(d.get("name")) for d in diagrams)
                raise ValueError(f"No page named {page_name!r} in {file_path}. Available pages: {available}")
            scope, chosen_name = match, match.get("name")
        else:
            dfd_like = next(
                (d for d in diagrams if re.search(r"\bdfd\b|data.?flow", d.get("name") or "", re.IGNORECASE)),
                None,
            )
            scope = dfd_like if dfd_like is not None else diagrams[0]
            chosen_name = scope.get("name")
            if dfd_like is None:
                names = ", ".join(repr(d.get("name")) for d in diagrams)
                print(f"      [ingestion] {file_path} has multiple pages ({names}); "
                      f"parsing {chosen_name!r} since none looked like a DFD by name "
                      f"(pass page_name= to pick a different one explicitly)")

    cells = scope.findall(".//mxCell")
    if not cells:
        raise ValueError(
            f"No <mxCell> elements found in {file_path}"
            + (f" (page {chosen_name!r})" if chosen_name else "")
            + ". If this file was exported with compression enabled, re-export "
            "from draw.io with 'Uncompressed XML' checked (Extras > Edit "
            "Diagram, or the export dialog's 'Compressed' checkbox unticked)."
        )
    return cells, chosen_name


def _cell_rect(cell) -> Optional[tuple[float, float, float, float]]:
    """A cell's (x, y, width, height) - but only if it's absolutely
    positioned (has an explicit x). Children of draw.io's built-in "List"
    widget (used for legends/reference tables) are laid out with only a
    relative y offset and no x at all; that's how we tell a real, freely
    placed diagram element apart from a legend row using the same shape."""
    geo = cell.find("mxGeometry")
    if geo is None or geo.get("x") is None:
        return None
    try:
        return (
            float(geo.get("x", 0)), float(geo.get("y", 0)),
            float(geo.get("width", 0)), float(geo.get("height", 0)),
        )
    except (TypeError, ValueError):
        return None


def _is_boundary_style(style: str) -> bool:
    """Dashed, unfilled rectangles are a very common informal way to draw a
    trust-zone/boundary overlay around other shapes in draw.io, without
    using the actual 'swimlane' shape (which sets a real XML parent link;
    these don't - they're purely a visual overlay, detected by geometric
    containment instead - see _zone_by_containment)."""
    style_lower = (style or "").lower()
    return "dashed=1" in style_lower and "swimlane" not in style_lower


def _is_text_annotation_style(style: str) -> bool:
    """draw.io's plain floating text label shape - used for protocol labels
    sitting near an arrow, boundary captions, etc. It's decoration, not a
    system component, even though it's technically a vertex cell."""
    return (style or "").strip().lower().startswith("text;")


def _style_confidence(style: str) -> float:
    """How sure _classify_style() is about its guess, purely from the style
    string - a recognized style substring is a much stronger signal than the
    generic 'rounded rectangle, could be anything' default."""
    style_lower = (style or "").lower()
    for pattern, _kind in _STYLE_RULES:
        if re.search(pattern, style_lower):
            return 0.85
    if "rounded" in style_lower:
        return 0.6
    return 0.4


def _parse_drawio_impl(
    file_path: str, page_name: Optional[str] = None
) -> tuple[SystemModel, dict[str, dict[str, float]]]:
    """Does the real work for parse_drawio(); also returns a confidence map
    ({"nodes": {node_id: 0..1}, "flows": {flow_id: 0..1}}) for callers (like
    the ingestion service's confirm-and-correct screen) that want to flag
    uncertain guesses for human review. parse_drawio() itself discards this,
    since SystemModel has no field to carry it and pipeline.py only expects
    a SystemModel back.
    """
    cells, chosen_page = _iter_mxcells(file_path, page_name=page_name)

    # Real drawio swimlanes: an actual XML parent link, so containment is exact.
    containers: dict[str, str] = {}
    for cell in cells:
        style = cell.get("style") or ""
        if cell.get("vertex") == "1" and "swimlane" in style.lower():
            zone_name = _strip_html_label(cell.get("value")) or "internal"
            containers[cell.get("id", "")] = zone_name.lower()

    # Informal dashed-box trust-zone overlays: no real parent link, so we
    # resolve membership geometrically (does a node's center fall inside the
    # box?). Nested boxes (e.g. Internet > User's Network > User's Machine)
    # are resolved to the smallest (most specific) one that contains a node.
    boundaries: list[tuple[str, tuple[float, float, float, float]]] = []
    boundary_ids: set[str] = set()
    for cell in cells:
        style = cell.get("style") or ""
        if cell.get("vertex") != "1" or not _is_boundary_style(style):
            continue
        rect = _cell_rect(cell)
        label = _strip_html_label(cell.get("value"))
        if rect is None or not label:
            continue
        boundaries.append((label.lower(), rect))
        boundary_ids.add(cell.get("id", ""))

    def _zone_by_containment(rect: Optional[tuple[float, float, float, float]]) -> Optional[str]:
        if rect is None:
            return None
        x, y, w, h = rect
        cx, cy = x + w / 2, y + h / 2
        best_zone, best_area = None, None
        for zone_name, (bx, by, bw, bh) in boundaries:
            if bx <= cx <= bx + bw and by <= cy <= by + bh:
                area = bw * bh
                if best_area is None or area < best_area:
                    best_zone, best_area = zone_name, area
        return best_zone

    nodes: list[Node] = []
    node_confidence: dict[str, float] = {}
    used_ids: set[str] = set()
    id_map: dict[str, str] = {}
    unnamed_count = 0
    for cell in cells:
        style = cell.get("style") or ""
        cell_id = cell.get("id", "")
        if cell.get("vertex") != "1":
            continue
        if "swimlane" in style.lower() or cell_id in boundary_ids:
            continue  # a container/boundary, not a component itself
        if _is_text_annotation_style(style):
            continue  # floating label/caption, not a real component
        rect = _cell_rect(cell)
        if rect is None:
            continue  # relative-positioned child of a legend/list widget, not a real node

        label = _strip_html_label(cell.get("value"))
        confidence = _style_confidence(style)
        if not label:
            # A real, visible shape with no legible label. Keep it (an
            # existing-but-unlabeled node is real information a human still
            # needs to see and fix), rather than silently dropping it.
            unnamed_count += 1
            label = f"Unnamed element {unnamed_count}"
            confidence = min(confidence, 0.3)
        our_id = _unique_id(_slugify(label), used_ids)
        used_ids.add(our_id)
        id_map[cell_id] = our_id

        trust_zone = containers.get(cell.get("parent", "")) or _zone_by_containment(rect) or "internal"
        nodes.append(
            Node(id=our_id, name=label, kind=_classify_style(style, label), trust_zone=trust_zone)
        )
        node_confidence[our_id] = confidence

    flows: list[Flow] = []
    flow_confidence: dict[str, float] = {}
    for index, cell in enumerate(cells, start=1):
        if cell.get("edge") != "1":
            continue
        source = id_map.get(cell.get("source", ""))
        target = id_map.get(cell.get("target", ""))
        if not source or not target:
            continue  # dangling edge, or one attached to a container rather than a node
        label = _strip_html_label(cell.get("value"))
        protocol, encrypted = _detect_protocol_and_encryption(label)
        flow_id = f"f{index}"
        flows.append(Flow(id=flow_id, source=source, target=target, protocol=protocol, encrypted=encrypted))
        flow_confidence[flow_id] = 0.8 if label else 0.6

    model = SystemModel(
        metadata=Metadata(title=chosen_page or _title_from_path(file_path), source="manual-upload"),
        nodes=nodes,
        flows=flows,
        trust_boundaries=_build_trust_boundaries(nodes),
    )
    return model, {"nodes": node_confidence, "flows": flow_confidence}


def parse_drawio(file_path: str, page_name: Optional[str] = None) -> SystemModel:
    """Read a .drawio XML file and return a SystemModel.

    If the file has multiple pages, only one is parsed - by default,
    whichever page's name looks like a data-flow diagram ('DFD', 'data
    flow'), falling back to the first page otherwise. Pass page_name to
    pick a specific page explicitly (e.g. parse_drawio(path, page_name="PFD")).

    Real drawio 'swimlane' shapes and dashed unfilled boxes drawn around
    other shapes are both treated as trust-boundary containers rather than
    nodes (their label becomes the trust_zone name for whatever's inside
    them - via an XML parent link for swimlanes, via geometric containment
    for dashed overlays, since those don't set a real parent link). Floating
    text-only annotations and legend/reference-table rows (identified by
    lacking absolute x,y position - they're relatively laid out inside a
    List widget) are excluded rather than treated as nodes. Remaining vertex
    cells become Nodes (kind guessed from style, falling back to the
    label's wording); edge cells become Flows, with protocol/encrypted
    inferred from the edge label. We generate our own short ids from each
    node's label rather than reusing drawio's opaque internal cell ids.
    """
    model, _confidence = _parse_drawio_impl(file_path, page_name=page_name)
    return model


# ---------------------------------------------------------------------------
# parse_mermaid
# ---------------------------------------------------------------------------
#
# Supported node shapes:
#   A[Label]     process    (rectangle)      A(Label)     process   (rounded)
#   A((Label))   external   (circle/actor)   A([Label])   external  (stadium)
#   A[(Label)]   datastore  (cylinder)       A{Label}     process   (diamond)
# Supported edges: -->  ---  -.->  ==>  optionally with |label|.
# `subgraph NAME ... end` blocks map to trust_zone / TrustBoundary, same as
# drawio's swimlanes.

_SHAPE_NODE_RE = re.compile(
    r"(?P<id>[A-Za-z0-9_]+)"
    r"(?:"
    r"\[\((?P<cylinder>[^\]\)]*)\)\]"
    r"|\(\[(?P<stadium>[^\]\)]*)\]\)"
    r"|\(\((?P<circle>[^\)]*)\)\)"
    r"|\{(?P<diamond>[^}]*)\}"
    r"|\[(?P<rect>[^\]]*)\]"
    r"|\((?P<round>[^\)]*)\)"
    r")"
)
_EDGE_RE = re.compile(
    r"(?P<source>[A-Za-z0-9_]+)\s*"
    r"(?:-->|---|==>|-\.->)\s*"
    r"(?:\|(?P<label>[^|]*)\|\s*)?"
    r"(?P<target>[A-Za-z0-9_]+)"
)
# Only shapes with an unambiguous semantic meaning override keyword-based
# inference (a cylinder IS a datastore in DFD convention regardless of what
# it's labeled). Plain rectangles/rounded-rects/diamonds carry no such
# signal, so those are left out here and fall through to _infer_kind()
# instead - otherwise a rectangle labeled "Web client" would incorrectly
# come out as PROCESS just because rectangles default that way.
_SHAPE_TO_KIND = {
    "cylinder": NodeKind.DATASTORE,
    "stadium": NodeKind.EXTERNAL,
    "circle": NodeKind.EXTERNAL,
}
_SUBGRAPH_START_RE = re.compile(r"^\s*subgraph\s+(.+?)\s*$", re.IGNORECASE)
_SUBGRAPH_END_RE = re.compile(r"^\s*end\s*$", re.IGNORECASE)
_HEADER_RE = re.compile(r"^\s*(graph|flowchart)\b", re.IGNORECASE)


def _shape_match_info(match: re.Match) -> tuple[Optional[str], Optional[str]]:
    """Given a _SHAPE_NODE_RE match, return (shape_key, label_text)."""
    for key in ("cylinder", "stadium", "circle", "diamond", "rect", "round"):
        value = match.group(key)
        if value is not None:
            return key, value.strip().strip('"')
    return None, None


def _clean_subgraph_name(raw: str) -> str:
    match = re.match(r"^([A-Za-z0-9_]+)\s*(\[.*?\]|\(.*?\))?\s*$", raw.strip())
    if not match:
        return raw.strip().strip('"').lower()
    ident, shape = match.group(1), match.group(2)
    if shape:
        return shape[1:-1].strip().lower()
    return ident.strip('"').lower()


def parse_mermaid(file_path: str) -> SystemModel:
    """Read a Mermaid flowchart definition and return a SystemModel.

    Node shapes give a kind hint (cylinder -> datastore, etc.), falling back
    to keyword-matching the label when a node has no shape (e.g. a bare
    endpoint that's never given its own definition line). `subgraph ... end`
    blocks become trust_zone / TrustBoundary. Edge labels (`-->|HTTPS|`) are
    checked for known protocols to set Flow.protocol / Flow.encrypted.
    """
    model, _confidence = _parse_mermaid_impl(file_path)
    return model


def _parse_mermaid_impl(file_path: str) -> tuple[SystemModel, dict[str, dict[str, float]]]:
    """Does the real work for parse_mermaid(); also returns a confidence map
    (see _parse_drawio_impl's docstring for the shape and why)."""
    text = Path(file_path).read_text()
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    if not lines:
        raise ValueError(f"Empty Mermaid source: {file_path}")

    node_ids: dict[str, str] = {}       # mermaid id -> our generated id
    node_kind: dict[str, NodeKind] = {}
    node_name: dict[str, str] = {}
    node_zone: dict[str, str] = {}
    node_had_shape: dict[str, bool] = {}
    node_order: list[str] = []
    used_ids: set[str] = set()
    zone_stack: list[str] = []
    raw_edges: list[tuple[str, str, Optional[str]]] = []

    def register(raw_id: str, shape_key: Optional[str], label: Optional[str]) -> None:
        zone = zone_stack[-1] if zone_stack else "internal"
        if raw_id not in node_order:
            node_order.append(raw_id)
            node_zone[raw_id] = zone
            node_name[raw_id] = label or raw_id
            node_kind[raw_id] = _SHAPE_TO_KIND.get(shape_key) if shape_key else None
            node_had_shape[raw_id] = shape_key is not None
        elif shape_key and node_kind.get(raw_id) is None:
            # Upgrade a previously-bare endpoint once we see its real shape definition.
            node_name[raw_id] = label or node_name[raw_id]
            node_kind[raw_id] = _SHAPE_TO_KIND.get(shape_key)
            node_had_shape[raw_id] = True

    for line in lines:
        if _HEADER_RE.match(line) or line.startswith("%%"):
            continue

        subgraph_start = _SUBGRAPH_START_RE.match(line)
        if subgraph_start:
            zone_stack.append(_clean_subgraph_name(subgraph_start.group(1)))
            continue
        if _SUBGRAPH_END_RE.match(line):
            if zone_stack:
                zone_stack.pop()
            continue

        has_edge = re.search(r"(-->|---|==>|-\.->)", line)
        if has_edge:
            for m in _SHAPE_NODE_RE.finditer(line):
                shape_key, label = _shape_match_info(m)
                register(m.group("id"), shape_key, label)
            stripped = _SHAPE_NODE_RE.sub(lambda m: m.group("id"), line)
            edge_match = _EDGE_RE.search(stripped)
            if edge_match:
                source, target = edge_match.group("source"), edge_match.group("target")
                label = edge_match.group("label")
                register(source, None, None)
                register(target, None, None)
                raw_edges.append((source, target, label.strip().strip('"') if label else None))
        else:
            m = _SHAPE_NODE_RE.match(line)
            if m and m.group("id"):
                shape_key, label = _shape_match_info(m)
                register(m.group("id"), shape_key, label)

    nodes: list[Node] = []
    node_confidence: dict[str, float] = {}
    for raw_id in node_order:
        name = node_name[raw_id]
        kind = node_kind.get(raw_id) or _infer_kind(name)
        our_id = _unique_id(_slugify(name), used_ids)
        used_ids.add(our_id)
        node_ids[raw_id] = our_id
        nodes.append(Node(id=our_id, name=name, kind=kind, trust_zone=node_zone[raw_id]))
        # A node with an explicit shape definition (of any kind) is a much
        # more confident guess than one we only ever saw as a bare edge
        # endpoint (e.g. the "Mystery" node in "App --> Mystery").
        node_confidence[our_id] = 0.85 if node_kind.get(raw_id) else (0.7 if node_had_shape.get(raw_id) else 0.3)

    flows: list[Flow] = []
    flow_confidence: dict[str, float] = {}
    for index, (src_raw, tgt_raw, label) in enumerate(raw_edges, start=1):
        source, target = node_ids.get(src_raw), node_ids.get(tgt_raw)
        if not source or not target:
            continue
        protocol, encrypted = _detect_protocol_and_encryption(label or "")
        flow_id = f"f{index}"
        flows.append(Flow(id=flow_id, source=source, target=target, protocol=protocol, encrypted=encrypted))
        flow_confidence[flow_id] = 0.85 if label else 0.6

    model = SystemModel(
        metadata=Metadata(title=_title_from_path(file_path), source="manual-upload"),
        nodes=nodes,
        flows=flows,
        trust_boundaries=_build_trust_boundaries(nodes),
    )
    return model, {"nodes": node_confidence, "flows": flow_confidence}


# ---------------------------------------------------------------------------
# extract_from_image
# ---------------------------------------------------------------------------

def extract_from_image(image_path: str) -> SystemModel:
    """Use a vision-capable AI model to read a diagram from a picture.

    Delegates to the configured backend (mock / ollama / openai_compatible,
    see ingestion/vision_backend.py and its P1_VISION_* env vars), then
    normalizes the raw elements/connections into Node/Flow objects and
    validates the result as a SystemModel.

    Elements below P1_CONFIDENCE_THRESHOLD (default 0.5) are dropped rather
    than included as low-confidence guesses - the onboarding notes call
    hallucinated/merged nodes the #1 failure mode for this stage, and a
    dropped low-confidence node is a safer default than a wrong one silently
    treated as ground truth. Set the threshold to 0 to keep everything.
    """
    model, _confidence = _extract_from_image_impl(image_path)
    return model


def _extract_from_image_impl(image_path: str) -> tuple[SystemModel, dict[str, dict[str, float]]]:
    """Does the real work for extract_from_image(); also returns a confidence
    map (see _parse_drawio_impl's docstring for the shape and why) built
    directly from the vision model's self-reported per-element confidence."""
    import os

    backend = get_backend()
    raw = backend.extract(image_path)

    threshold = float(os.environ.get("P1_CONFIDENCE_THRESHOLD", "0.5"))
    raw_elements = raw.get("elements", [])
    raw_connections = raw.get("connections", [])

    nodes: list[Node] = []
    node_confidence: dict[str, float] = {}
    used_ids: set[str] = set()
    name_to_id: dict[str, str] = {}
    dropped = 0
    for el in raw_elements:
        name = el.get("name") or "Unnamed element"
        confidence = float(el.get("confidence", 0.5))
        if confidence < threshold:
            dropped += 1
            continue
        our_id = _unique_id(_slugify(name), used_ids)
        used_ids.add(our_id)
        name_to_id[name] = our_id
        el_type = el.get("type")
        kind = _PROTOTYPE_TYPE_TO_KIND.get(el_type) or _infer_kind(name)
        nodes.append(Node(id=our_id, name=name, kind=kind, trust_zone="internal"))
        node_confidence[our_id] = confidence

    if dropped:
        print(f"      [ingestion] dropped {dropped} low-confidence element(s) "
              f"below P1_CONFIDENCE_THRESHOLD={threshold} (see extract_from_image)")

    flows: list[Flow] = []
    flow_confidence: dict[str, float] = {}
    for index, conn in enumerate(raw_connections, start=1):
        source = name_to_id.get(conn.get("source_name"))
        target = name_to_id.get(conn.get("target_name"))
        if not source or not target:
            continue  # references an element that was dropped or never listed
        label = conn.get("label") or ""
        protocol, encrypted = _detect_protocol_and_encryption(label)
        flow_id = f"f{index}"
        flows.append(Flow(id=flow_id, source=source, target=target, protocol=protocol, encrypted=encrypted))
        flow_confidence[flow_id] = float(conn.get("confidence", 0.5))

    model = SystemModel(
        metadata=Metadata(title=_title_from_path(image_path), source="ai-vision"),
        nodes=nodes,
        flows=flows,
        trust_boundaries=_build_trust_boundaries(nodes),
    )
    return model, {"nodes": node_confidence, "flows": flow_confidence}
