"""
Owned by: Person 2 (Architecture)

Rendering + diffing helpers for the Architecture / Improved-design tabs.

Two jobs:

1. to_dot()  - turn a SystemModel into a Graphviz DOT string, which
   Streamlit renders with st.graphviz_chart(). Streamlit bundles its own
   renderer, so this works with no internet connection and no extra pip
   package - important because this project has to run air-gapped.

2. diff_models() - compute the ACTUAL field-level differences between
   two SystemModels.

Why (2) matters for correctness: the UI must never show the user what a
rule *claims* it will change. Fixes overlap - accepting "encrypt f2"
also upgrades f2's protocol, because you cannot encrypt over plain
HTTP. If the UI listed rule intentions it would double-count and
mislead. So we apply the accepted fixes, then diff the before and after
models and show that. What the user sees is ground truth.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from schemas.system_model import NodeKind, SystemModel

# DFD-conventional shapes
_SHAPES = {
    NodeKind.EXTERNAL: "box",       # external entity
    NodeKind.PROCESS: "ellipse",    # process / service
    NodeKind.DATASTORE: "cylinder",  # datastore
}

_ZONE_FILL = {
    "internet": "#fde8e8", "public": "#fde8e8", "external": "#fde8e8",
    "dmz": "#fff4e0", "perimeter": "#fff4e0", "edge": "#fff4e0",
    "internal": "#e8f2fd", "private": "#e8f2fd", "trusted": "#e8f2fd",
    "restricted": "#e9f7ef", "secure": "#e9f7ef", "vault": "#e9f7ef",
}


def _esc(text: str) -> str:
    """Escape a string for safe inclusion in a DOT label."""
    return str(text).replace("\\", "\\\\").replace('"', '\\"')


def _fill_for(zone: str) -> str:
    return _ZONE_FILL.get(zone.strip().lower(), "#f2f2f2")


def to_dot(
    model: SystemModel,
    changed_flow_ids: Optional[set[str]] = None,
    title: str = "",
) -> str:
    """Render the model as Graphviz DOT.

    changed_flow_ids: flows to highlight (drawn thick and orange) - used
    to show at a glance what an accepted upgrade actually altered.
    """
    changed = changed_flow_ids or set()
    lines = [
        "digraph SystemModel {",
        "  rankdir=LR;",
        "  bgcolor=transparent;",
        '  node [style="filled", fontname="Helvetica", fontsize=10];',
        '  edge [fontname="Helvetica", fontsize=9];',
    ]
    if title:
        lines.append(f'  labelloc="t"; label="{_esc(title)}";')

    # Group nodes into trust-zone clusters
    zones: dict[str, list] = {}
    for n in model.nodes:
        zones.setdefault(n.trust_zone, []).append(n)

    for i, (zone, nodes) in enumerate(sorted(zones.items())):
        lines.append(f"  subgraph cluster_{i} {{")
        lines.append(f'    label="{_esc(zone)} zone";')
        lines.append('    style="dashed"; color="#999999"; fontsize=10;')
        for n in nodes:
            shape = _SHAPES.get(n.kind, "box")
            lines.append(
                f'    "{_esc(n.id)}" [label="{_esc(n.name)}", shape={shape}, '
                f'fillcolor="{_fill_for(n.trust_zone)}"];'
            )
        lines.append("  }")

    for f in model.flows:
        bits = []
        if f.protocol:
            bits.append(str(f.protocol))
        if f.data_classification:
            bits.append(str(f.data_classification))
        label = " / ".join(bits)

        if f.id in changed:
            color, style, width = "#e07b00", "solid", "2.5"
        elif f.encrypted:
            color, style, width = "#2e7d32", "solid", "1.2"
        elif f.encrypted is False:
            color, style, width = "#c62828", "dashed", "1.2"
        else:  # unknown
            color, style, width = "#888888", "dotted", "1.2"

        marks = []
        if f.encrypted:
            marks.append("encrypted")
        if f.authenticated:
            marks.append("auth")
        if marks:
            label = f"{label}\\n({', '.join(marks)})" if label else f"({', '.join(marks)})"

        lines.append(
            f'  "{_esc(f.source)}" -> "{_esc(f.target)}" '
            f'[label="{_esc(label)}", color="{color}", fontcolor="{color}", '
            f'style={style}, penwidth={width}];'
        )

    lines.append("}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# True field-level diff
# ---------------------------------------------------------------------------
@dataclass
class FieldChange:
    entity_type: str   # "flow" | "node" | "metadata"
    entity_id: str
    label: str         # human-readable, e.g. "API gateway -> Auth service"
    field: str
    before: object
    after: object

    def describe(self) -> str:
        return f"{self.field}: {self.before!r} -> {self.after!r}"


_FLOW_FIELDS = ("protocol", "encrypted", "authenticated", "data_classification",
                "source", "target")
_NODE_FIELDS = ("name", "kind", "trust_zone")


def diff_models(before: SystemModel, after: SystemModel) -> list[FieldChange]:
    """Every concrete field difference between two models.

    This is what the UI shows the user - not what the rules intended to
    do, but what actually differs.
    """
    changes: list[FieldChange] = []

    before_flows = {f.id: f for f in before.flows}
    after_flows = {f.id: f for f in after.flows}

    def flow_label(f) -> str:
        s = after.node_by_id(f.source) or before.node_by_id(f.source)
        t = after.node_by_id(f.target) or before.node_by_id(f.target)
        return f"{s.name if s else f.source} -> {t.name if t else f.target}"

    for fid, af in after_flows.items():
        bf = before_flows.get(fid)
        if bf is None:
            changes.append(FieldChange("flow", fid, flow_label(af), "(new flow)", None, fid))
            continue
        for field in _FLOW_FIELDS:
            b, a = getattr(bf, field), getattr(af, field)
            if b != a:
                changes.append(FieldChange("flow", fid, flow_label(af), field, b, a))

    for fid, bf in before_flows.items():
        if fid not in after_flows:
            changes.append(FieldChange("flow", fid, flow_label(bf), "(removed flow)", fid, None))

    before_nodes = {n.id: n for n in before.nodes}
    after_nodes = {n.id: n for n in after.nodes}
    for nid, an in after_nodes.items():
        bn = before_nodes.get(nid)
        if bn is None:
            changes.append(FieldChange("node", nid, an.name, "(new node)", None, an.name))
            continue
        for field in _NODE_FIELDS:
            b, a = getattr(bn, field), getattr(an, field)
            if b != a:
                changes.append(FieldChange("node", nid, an.name, field, b, a))

    for nid, bn in before_nodes.items():
        if nid not in after_nodes:
            changes.append(FieldChange("node", nid, bn.name, "(removed node)", bn.name, None))

    if before.metadata.version != after.metadata.version:
        changes.append(FieldChange("metadata", "-", before.metadata.title, "version",
                                   before.metadata.version, after.metadata.version))

    return changes


def changed_flow_ids(before: SystemModel, after: SystemModel) -> set[str]:
    """Just the ids of flows that actually changed - for diagram highlighting."""
    return {c.entity_id for c in diff_models(before, after) if c.entity_type == "flow"}
