"""
Owned by: Person 2 (Architecture)

DESIGN-QUALITY RULES
====================
These are the headline rules. Unlike the security rules in rules.py -
which change settings on existing connections - these say the *shape* of
the architecture is wrong, and propose a structural fix: add a
component, route traffic through it, split a shared resource.

Example of the difference:

    rules.py        "flow f2 isn't encrypted"          -> encrypted = True
    design_rules.py "users reach your service with no  -> insert a validation
                     validation layer in between"          middleware node

Each rule returns both a RuleResult (so it shows up in the same findings
list as everything else) and a DesignProposal carrying the actual
transformation.

WHERE THESE COME FROM
----------------------
These are architecture patterns, not a published rule catalogue, and it
would be dishonest to cite them as one:

  * API gateway / single entry point   - microSecEnD R1, and the standard
                                          microservice gateway pattern
  * Service layer in front of storage  - classic layering / defence in depth
  * Database-per-service               - microservice literature
                                          (shared-database antipattern)
  * Input validation at the edge       - OWASP ASVS V5 (validation), applied
                                          structurally rather than as a check
  * Redundancy on the critical path    - general availability practice
  * Central logging                    - microSecEnD R11/R12

The first, third and sixth trace to sources; the rest are well-known
patterns applied by hand. None of these were machine-validated against a
dataset.
"""
from __future__ import annotations

from architecture.rules import Rule, RuleResult
from architecture.transforms import (
    DesignProposal,
    add_node,
    interpose,
    internal_zone,
    make_node,
    perimeter_zone,
    unique_node_id,
    zone_of,
)
from schemas.system_model import Node, NodeKind, SystemModel

# Names that suggest a node already performs an edge-control job.
_EDGE_CONTROL_HINTS = {
    "gateway", "api gateway", "proxy", "reverse proxy", "waf", "middleware",
    "ingress", "load balancer", "loadbalancer", "lb", "bff", "edge", "apigw",
    "front door", "cdn", "firewall",
}
_VALIDATION_HINTS = {"validation", "validator", "waf", "sanitis", "sanitiz", "middleware"}
_LOGGING_HINTS = {"log", "logging", "audit", "siem", "monitor", "observab", "telemetry"}
_QUEUE_HINTS = {"queue", "broker", "kafka", "rabbit", "sqs", "pubsub", "bus", "stream"}


def _looks_like(node: Node, hints: set[str]) -> bool:
    text = f"{node.id} {node.name}".lower()
    return any(h in text for h in hints)


def _has_node_like(model: SystemModel, hints: set[str]) -> bool:
    return any(_looks_like(n, hints) for n in model.nodes)


def _external_flows(model: SystemModel) -> list:
    out = []
    for f in model.flows:
        src = model.node_by_id(f.source)
        if src and src.kind == NodeKind.EXTERNAL:
            out.append(f)
    return out


def _fail(rule_id: str, reason: str, severity: str, reference: str) -> RuleResult:
    return RuleResult(rule_id, False, reason, severity, reference, "deterministic")


def _pass(rule_id: str, reason: str, severity: str, reference: str) -> RuleResult:
    return RuleResult(rule_id, True, reason, severity, reference, "deterministic")


# ===========================================================================
# 1. API gateway - one front door
# ===========================================================================
def _rule_api_gateway(model: SystemModel) -> tuple[list[RuleResult], list[DesignProposal]]:
    rid = "DESIGN-api-gateway"
    ref = "microSecEnD R1 / API gateway pattern"
    ext = _external_flows(model)
    if not ext:
        return [], []

    targets = {f.target for f in ext}
    if len(targets) <= 1:
        return [_pass(rid, f"External traffic already enters through a single "
                           f"component ({next(iter(targets))}).", "high", ref)], []

    flow_ids = [f.id for f in ext]
    zone = perimeter_zone(model)
    new_id = unique_node_id(model, "api_gateway")

    def apply(m: SystemModel, _id=new_id, _zone=zone, _flows=flow_ids) -> None:
        interpose(m, make_node(_id, "API gateway", NodeKind.PROCESS, _zone), _flows)

    reason = (f"Outside traffic enters this system at {len(targets)} separate places "
              f"({', '.join(sorted(targets))}). Every one of those is a front door that "
              f"has to independently get authentication, rate limiting, logging and TLS "
              f"right. Route them all through one API gateway instead, so those controls "
              f"are written once and applied everywhere.")
    return [_fail(rid, reason, "high", ref)], [DesignProposal(
        rule_id=rid, title="Add an API gateway as the single entry point",
        rationale=reason, severity="high", reference=ref, priority=2,
        new_node_ids=[new_id], affected_flow_ids=flow_ids, apply=apply,
    )]


# ===========================================================================
# 2. Input validation middleware at the edge
# ===========================================================================
def _rule_validation_middleware(model: SystemModel) -> tuple[list[RuleResult], list[DesignProposal]]:
    rid = "DESIGN-validation-middleware"
    ref = "OWASP ASVS V5 (input validation), applied structurally"
    ext = _external_flows(model)
    if not ext:
        return [], []

    unguarded = []
    for f in ext:
        target = model.node_by_id(f.target)
        if target is None:
            continue
        if _looks_like(target, _VALIDATION_HINTS):
            continue
        unguarded.append(f)

    if not unguarded:
        return [_pass(rid, "External traffic already passes through a component that "
                           "looks like a validation or filtering layer.", "high", ref)], []

    # If every unguarded target is already an edge control (a gateway), this
    # is a weaker finding: the component exists, we just can't tell whether
    # it validates. Say that honestly rather than proposing a duplicate.
    all_edge = all(_looks_like(model.node_by_id(f.target), _EDGE_CONTROL_HINTS)
                   for f in unguarded if model.node_by_id(f.target))
    flow_ids = [f.id for f in unguarded]
    zone = perimeter_zone(model)
    new_id = unique_node_id(model, "validation_middleware")

    def apply(m: SystemModel, _id=new_id, _zone=zone, _flows=flow_ids) -> None:
        interpose(m, make_node(_id, "Input validation middleware",
                               NodeKind.PROCESS, _zone), _flows)

    if all_edge:
        reason = (f"External requests reach {', '.join(sorted({f.target for f in unguarded}))} "
                  f"directly. That component is an edge control, but nothing in the design "
                  f"records that it validates or sanitises input. Either confirm it does, "
                  f"or add an explicit validation middleware in front of it so the "
                  f"responsibility is visible in the architecture rather than assumed.")
        severity = "medium"
    else:
        reason = (f"External requests go straight into "
                  f"{', '.join(sorted({f.target for f in unguarded}))} with no validation "
                  f"or filtering layer in between. Untrusted input reaches business logic "
                  f"unchecked. Insert a validation middleware so every request is "
                  f"schema-checked, size-limited and sanitised in one place, before it "
                  f"reaches anything that matters.")
        severity = "high"

    return [_fail(rid, reason, severity, ref)], [DesignProposal(
        rule_id=rid, title="Insert an input validation middleware at the edge",
        rationale=reason, severity=severity, reference=ref, priority=3,
        new_node_ids=[new_id], affected_flow_ids=flow_ids, apply=apply,
    )]


# ===========================================================================
# 3. Service layer in front of storage
# ===========================================================================
def _rule_service_layer(model: SystemModel) -> tuple[list[RuleResult], list[DesignProposal]]:
    rid = "DESIGN-service-layer-before-datastore"
    ref = "layering / defence in depth"
    exposed = []
    for f in _external_flows(model):
        target = model.node_by_id(f.target)
        if target and target.kind == NodeKind.DATASTORE:
            exposed.append(f)

    if not exposed:
        return [_pass(rid, "No external actor reaches a datastore directly.",
                      "critical", ref)], []

    flow_ids = [f.id for f in exposed]
    zone = zone_of(model, exposed[0].target, internal_zone(model))
    new_id = unique_node_id(model, "data_service")

    store_ids = sorted({f.target for f in exposed})

    def apply(m: SystemModel, _id=new_id, _zone=zone, _stores=store_ids) -> None:
        # Resolved at apply time, not baked in: if a gateway was inserted
        # first, the flow reaching the datastore now comes FROM the gateway,
        # so we interpose on whatever currently points at the store from
        # outside or from an edge component. Baking flow ids here was a bug -
        # the service layer silently did nothing once a gateway existed.
        targets = []
        for f in m.flows:
            if f.target not in _stores:
                continue
            src = m.node_by_id(f.source)
            if src is None:
                continue
            if src.kind == NodeKind.EXTERNAL or _looks_like(src, _EDGE_CONTROL_HINTS):
                targets.append(f.id)
        if targets:
            interpose(m, make_node(_id, "Data access service", NodeKind.PROCESS, _zone),
                      targets)

    names = sorted({model.node_by_id(f.target).name for f in exposed
                    if model.node_by_id(f.target)})
    reason = (f"An external actor talks straight to {', '.join(names)}. There is nothing "
              f"in between to check authorisation, constrain what can be queried, or "
              f"apply business rules - whoever reaches the datastore gets whatever the "
              f"datastore will give them. Put a service in front of it so access goes "
              f"through code you control.")
    return [_fail(rid, reason, "critical", ref)], [DesignProposal(
        rule_id=rid, title="Insert a service layer in front of the datastore",
        rationale=reason, severity="critical", reference=ref, priority=4,
        new_node_ids=[new_id], affected_flow_ids=flow_ids, apply=apply,
    )]


# ===========================================================================
# 4. Database ownership - no shared datastore
# ===========================================================================
def _rule_datastore_ownership(model: SystemModel) -> tuple[list[RuleResult], list[DesignProposal]]:
    rid = "DESIGN-datastore-ownership"
    ref = "microservice shared-database antipattern"
    results: list[RuleResult] = []
    proposals: list[DesignProposal] = []

    for store in [n for n in model.nodes if n.kind == NodeKind.DATASTORE]:
        # A central logging sink is SUPPOSED to be written to by every
        # service - flagging it as a shared-database antipattern (including
        # one we proposed ourselves) would be a false positive.
        if _looks_like(store, _LOGGING_HINTS):
            continue
        writers = []
        for f in model.flows:
            src = model.node_by_id(f.source)
            if f.target == store.id and src and src.kind == NodeKind.PROCESS:
                writers.append(f)
        writer_ids = sorted({f.source for f in writers})

        if len(writer_ids) <= 1:
            results.append(_pass(f"{rid}:{store.id}",
                                 f"'{store.name}' is accessed by at most one service.",
                                 "high", ref))
            continue

        # Pick the owner by name affinity ("orders_db" -> "orders_svc"),
        # falling back to whichever service uses it most. Picking
        # alphabetically was a bug: it handed the Orders DB to Billing.
        def affinity(svc_id: str) -> tuple[int, int]:
            svc = model.node_by_id(svc_id)
            svc_words = set(f"{svc_id} {svc.name if svc else ''}".lower()
                            .replace("_", " ").replace("-", " ").split())
            store_words = set(f"{store.id} {store.name}".lower()
                              .replace("_", " ").replace("-", " ").split())
            generic = {"db", "database", "store", "service", "svc", "data"}
            shared = (svc_words & store_words) - generic
            usage = len([f for f in writers if f.source == svc_id])
            return (len(shared), usage)

        owner = max(writer_ids, key=affinity)
        rerouted = [f.id for f in writers if f.source != owner]
        owner_node = model.node_by_id(owner)
        owner_name = owner_node.name if owner_node else owner

        reason = (f"'{store.name}' is written to by {len(writer_ids)} different services "
                  f"({', '.join(writer_ids)}). They are now coupled through its schema - "
                  f"a change for one can break the others - and compromising any one of "
                  f"them exposes everyone's data. Give '{owner_name}' ownership and have "
                  f"the others go through it rather than reaching into the tables "
                  f"themselves.")
        results.append(_fail(f"{rid}:{store.id}", reason, "high", ref))

        def apply(m: SystemModel, _owner=owner, _flows=rerouted) -> None:
            for fid in _flows:
                for f in m.flows:
                    if f.id == fid:
                        f.target = _owner
                        break

        proposals.append(DesignProposal(
            rule_id=f"{rid}:{store.id}",
            title=f"Give '{owner_name}' sole ownership of '{store.name}'",
            rationale=reason, severity="high", reference=ref, priority=5,
            new_node_ids=[], affected_flow_ids=rerouted, apply=apply,
        ))

    return results, proposals


# ===========================================================================
# 5. Redundancy on the critical path
# ===========================================================================
def _rule_single_point_of_failure(model: SystemModel) -> tuple[list[RuleResult], list[DesignProposal]]:
    rid = "DESIGN-no-single-point-of-failure"
    ref = "availability / redundancy practice"
    ext = _external_flows(model)
    if not ext:
        return [], []

    targets = {f.target for f in ext}
    if len(targets) != 1:
        return [], []          # the gateway rule handles the multi-entry case

    entry_id = next(iter(targets))
    entry = model.node_by_id(entry_id)
    if entry is None:
        return [], []

    if _looks_like(entry, {"load balancer", "loadbalancer", "lb", "cluster", "ingress"}):
        return [_pass(rid, f"'{entry.name}' already looks like a balanced or "
                           f"clustered entry point.", "medium", ref)], []

    downstream = len({f.target for f in model.flows if f.source == entry_id})
    flow_ids = [f.id for f in ext]
    zone = zone_of(model, entry_id, perimeter_zone(model))
    new_id = unique_node_id(model, "load_balancer")

    def apply(m: SystemModel, _id=new_id, _zone=zone, _flows=flow_ids) -> None:
        interpose(m, make_node(_id, "Load balancer", NodeKind.PROCESS, _zone), _flows)

    reason = (f"Every external request depends on one instance of '{entry.name}', which "
              f"then fans out to {downstream} downstream component(s). If it stops, the "
              f"whole system is unreachable - there is no second path. Put a load "
              f"balancer in front of it so it can run as more than one instance and be "
              f"replaced without downtime.")
    return [_fail(rid, reason, "medium", ref)], [DesignProposal(
        rule_id=rid, title="Add a load balancer in front of the single entry point",
        rationale=reason, severity="medium", reference=ref, priority=1,
        new_node_ids=[new_id], affected_flow_ids=flow_ids, apply=apply,
    )]


# ===========================================================================
# 6. Central logging / observability
# ===========================================================================
def _rule_central_logging(model: SystemModel) -> tuple[list[RuleResult], list[DesignProposal]]:
    rid = "DESIGN-central-logging"
    ref = "microSecEnD R11/R12 (central logging)"
    if _has_node_like(model, _LOGGING_HINTS):
        return [_pass(rid, "A logging or monitoring component is present in the design.",
                      "medium", ref)], []

    services = [n for n in model.nodes if n.kind == NodeKind.PROCESS]
    if len(services) < 2:
        return [], []

    zone = internal_zone(model)
    new_id = unique_node_id(model, "central_logging")
    service_ids = [n.id for n in services]

    def apply(m: SystemModel, _id=new_id, _zone=zone, _services=service_ids) -> None:
        from architecture.transforms import unique_flow_id
        from schemas.system_model import Flow

        add_node(m, make_node(_id, "Central logging", NodeKind.DATASTORE, _zone))
        for sid in _services:
            m.flows.append(Flow(
                id=unique_flow_id(m, f"log__{sid}"),
                source=sid, target=_id, protocol="TLS",
                encrypted=True, authenticated=True, data_classification="internal",
            ))

    reason = (f"There are {len(services)} services and nowhere for their logs to go. "
              f"Without a central place to collect them, an incident has to be "
              f"reconstructed by opening each service one at a time, and anyone who "
              f"compromises a service can quietly delete its own trail. Add a central "
              f"logging component that every service ships to.")
    return [_fail(rid, reason, "medium", ref)], [DesignProposal(
        rule_id=rid, title="Add central logging for all services",
        rationale=reason, severity="medium", reference=ref, priority=6,
        new_node_ids=[new_id], affected_flow_ids=[], apply=apply,
    )]


# ===========================================================================
# Public entry points
# ===========================================================================
_DESIGN_RULES = [
    _rule_api_gateway,
    _rule_validation_middleware,
    _rule_service_layer,
    _rule_datastore_ownership,
    _rule_single_point_of_failure,
    _rule_central_logging,
]


def evaluate(model: SystemModel) -> tuple[list[RuleResult], list[DesignProposal]]:
    """Run every design rule. Returns (findings, proposals).

    Proposals are recomputed from the model each time rather than cached,
    so propose_upgrade() can regenerate exactly the same set without any
    shared state between calls.
    """
    results: list[RuleResult] = []
    proposals: list[DesignProposal] = []
    for fn in _DESIGN_RULES:
        r, p = fn(model)
        results.extend(r)
        proposals.extend(p)
    return results, proposals


def proposals_for(model: SystemModel, rule_ids: set[str]) -> list[DesignProposal]:
    """The proposals matching a set of accepted rule ids."""
    _, proposals = evaluate(model)
    return [p for p in proposals if p.rule_id in rule_ids]
