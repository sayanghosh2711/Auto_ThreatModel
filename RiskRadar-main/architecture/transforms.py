"""
Owned by: Person 2 (Architecture)

STRUCTURAL TRANSFORMATIONS
===========================
The security rules in rules.py change *settings* on existing arrows
(encrypted: false -> true). This file changes the *shape* of the
diagram: it inserts new components and reroutes traffic through them.

That difference is the point of the product. "Turn on TLS" is a config
change any scanner can suggest. "Put a validation middleware between
your users and your service, and route all external traffic through it"
is a design change, and it produces a visibly different diagram.

THE MAIN PRIMITIVE: interpose()
--------------------------------
Almost every design improvement is the same move - put something in the
middle of an existing connection:

    before:   Web client  ------------------->  API gateway
    after:    Web client  --> Validation  -->  API gateway

One operation covers validation middleware, API gateways, load
balancers, service layers in front of datastores, message queues, and
ownership services for shared databases.

HOW IDS ARE HANDLED
--------------------
interpose() keeps the ORIGINAL flow id on the first leg (A -> new node)
and creates a second leg with a derived id ("f1" -> "f1__leg2"). Keeping
the original id matters because Person 4's drift comparison and our own
diff both track flows by id - a rename would look like "the old flow
vanished and two new ones appeared" rather than "this flow now goes via
a middleware".

Security properties (protocol, encryption, authentication, data
classification) are copied onto both legs, so a structural change never
silently downgrades security on the path.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional

from schemas.system_model import Flow, Node, NodeKind, SystemModel


# ---------------------------------------------------------------------------
# A proposed design change
# ---------------------------------------------------------------------------
@dataclass
class DesignProposal:
    """One structural change we're proposing to the architecture.

    `apply` mutates a model IN PLACE - propose_upgrade only ever calls it
    on a deep copy, never on the caller's model.
    """
    rule_id: str                    # matches the RuleResult this came from
    title: str                      # e.g. "Insert an input validation middleware"
    rationale: str                  # why, in plain language
    severity: str
    reference: str
    priority: int                   # lower applies first (innermost change first)
    new_node_ids: list[str]         # what this adds, for highlighting
    affected_flow_ids: list[str]    # what it reroutes
    apply: Callable[[SystemModel], None] = field(repr=False, default=lambda m: None)


# ---------------------------------------------------------------------------
# Primitives
# ---------------------------------------------------------------------------
# Plaintext protocol -> its secure equivalent, for newly created legs.
_SECURE_PROTOCOL = {
    "http": "HTTPS", "tcp": "mTLS", "ftp": "FTPS", "telnet": "SSH",
    "ldap": "LDAPS", "ws": "WSS", "amqp": "AMQPS", "smtp": "SMTPS",
}


def unique_node_id(model: SystemModel, preferred: str) -> str:
    """A node id that doesn't collide with anything already in the model."""
    existing = {n.id for n in model.nodes}
    if preferred not in existing:
        return preferred
    i = 2
    while f"{preferred}_{i}" in existing:
        i += 1
    return f"{preferred}_{i}"


def unique_flow_id(model: SystemModel, preferred: str) -> str:
    existing = {f.id for f in model.flows}
    if preferred not in existing:
        return preferred
    i = 2
    while f"{preferred}_{i}" in existing:
        i += 1
    return f"{preferred}_{i}"


def add_node(model: SystemModel, node: Node) -> Node:
    """Add a node, and register it in the matching trust boundary if one
    is declared (otherwise the ZONE-declared-consistent rule would flag
    our own addition as inconsistent)."""
    model.nodes.append(node)
    for tb in model.trust_boundaries:
        if tb.name.strip().lower() == node.trust_zone.strip().lower():
            if node.id not in tb.node_ids:
                tb.node_ids.append(node.id)
            break
    return node


def interpose(model: SystemModel, node: Node, flow_ids: list[str]) -> None:
    """Insert `node` into the middle of each listed flow.

    A -> B becomes A -> node -> B. The original flow id stays on the
    first leg so downstream diffing still recognises it.
    """
    add_node(model, node)
    by_id = {f.id: f for f in model.flows}
    new_legs: list[Flow] = []

    for fid in flow_ids:
        flow = by_id.get(fid)
        if flow is None or flow.target == node.id:
            continue
        original_target = flow.target
        flow.target = node.id                       # leg 1: A -> node
        # Leg 2 is a BRAND NEW internal connection between two components we
        # are proposing. It must not inherit the outer leg's settings: an
        # anonymous public request arriving at the edge is fine, but the hop
        # from our middleware to the service behind it is internal traffic
        # and should be secure by construction. Inheriting authenticated=False
        # here was a bug - it meant restructuring introduced a weakness.
        new_legs.append(Flow(
            id=unique_flow_id(model, f"{fid}__leg2"),
            source=node.id,
            target=original_target,
            protocol=_SECURE_PROTOCOL.get((flow.protocol or "").strip().lower(),
                                          flow.protocol or "mTLS"),
            encrypted=True,
            authenticated=True,
            data_classification=flow.data_classification,
        ))

    model.flows.extend(new_legs)


def reroute(model: SystemModel, flow_id: str, new_target: str) -> None:
    """Point an existing flow at a different node."""
    for f in model.flows:
        if f.id == flow_id:
            f.target = new_target
            return


# ---------------------------------------------------------------------------
# Zone helpers - where should a newly proposed component live?
# ---------------------------------------------------------------------------
def zone_of(model: SystemModel, node_id: str, default: str = "internal") -> str:
    node = model.node_by_id(node_id)
    return node.trust_zone if node else default


def perimeter_zone(model: SystemModel) -> str:
    """Best guess at the model's perimeter/DMZ zone name, so proposed edge
    components land somewhere sensible rather than inventing a zone."""
    from architecture.rules import resolve_zones

    levels, _ = resolve_zones(model)
    for zone, level in levels.items():
        if level == 1:
            return zone
    # No perimeter exists yet - use whatever the first external-facing
    # target sits in, else fall back to a new named zone.
    for f in model.flows:
        src = model.node_by_id(f.source)
        if src and src.kind == NodeKind.EXTERNAL:
            return zone_of(model, f.target, "dmz")
    return "dmz"


def internal_zone(model: SystemModel) -> str:
    from architecture.rules import resolve_zones

    levels, _ = resolve_zones(model)
    for zone, level in levels.items():
        if level == 2:
            return zone
    return "internal"


def make_node(node_id: str, name: str, kind: NodeKind, zone: str) -> Node:
    return Node(id=node_id, name=name, kind=kind, trust_zone=zone)


# ---------------------------------------------------------------------------
# Applying a set of proposals
# ---------------------------------------------------------------------------
def apply_proposals(model: SystemModel,
                    proposals: list[DesignProposal]) -> tuple[list[str], list[str]]:
    """Apply proposals to `model` IN PLACE, innermost change first.

    Returns (applied_rule_ids, skipped_rule_ids).

    ORDERING MATTERS, and it's subtle. interpose() puts the new node
    directly in front of the flow's current target, so whichever
    component is inserted LAST ends up closest to the caller. To build
    the chain

        Customer -> load balancer -> gateway -> validation -> service

    we insert the service layer first and the load balancer last. So
    `priority` is "how deep in the chain this sits" (1 = outermost) and
    we apply in DESCENDING order.

    This lets proposals compose instead of colliding: inserting a gateway
    and a service layer on the same original connection produces
    Customer -> gateway -> data service -> DB, which is what you want,
    rather than one silently overriding the other.
    """
    applied: list[str] = []
    skipped: list[str] = []

    for proposal in sorted(proposals, key=lambda p: p.priority, reverse=True):
        try:
            proposal.apply(model)
            applied.append(proposal.rule_id)
        except Exception:
            # A proposal that can't apply cleanly is reported, not fatal -
            # the rest of the upgrade still goes ahead.
            skipped.append(proposal.rule_id)

    return applied, skipped
