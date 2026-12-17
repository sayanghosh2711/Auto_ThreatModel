"""
Owned by: Person 3 (Threats)

Rule-based STRIDE threat generation over a `SystemModel`.

Design notes
------------
* The rules below are a Python port of the subset of pytm's `threats.json`
  and Threagile's YAML rules that can actually be decided from the fields
  our `SystemModel` carries (kind, trust_zone, encrypted, authenticated,
  data_classification). Anything requiring facts we don't model (logging,
  key management, at-rest config) is either emitted as an explicit
  "unknown / needs review" finding or left out rather than guessed at.
* Every threat is *anchored*: its title names the specific flow or node
  attributes that triggered it, so the output is about this system rather
  than being a generic STRIDE checklist.
* CWE strings use the full `"CWE-311"` form (prefix included) — this is the
  format Person 4 parses for the Checkmarx filter. Threats where no CWE
  genuinely applies carry `cwe=None` instead of a forced mapping.
* AI enrichment is an injectable hook (`ai_enricher`), not a hard
  dependency: rules run offline and deterministically, and anything the
  enricher returns is validated against the model before it is kept
  (dangling node ids are dropped, not surfaced).
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional, Union

from schemas.system_model import Flow, Node, NodeKind, SystemModel


@dataclass
class Threat:
    id: str
    title: str
    stride_category: str
    cwe: Optional[str]
    severity: str
    affected_node_ids: list[str]


# --------------------------------------------------------------------------
# Vocabulary
# --------------------------------------------------------------------------

SPOOFING = "Spoofing"
TAMPERING = "Tampering"
REPUDIATION = "Repudiation"
INFO_DISCLOSURE = "Information Disclosure"
DENIAL_OF_SERVICE = "Denial of Service"
ELEVATION_OF_PRIVILEGE = "Elevation of Privilege"

STRIDE_CATEGORIES = {
    SPOOFING,
    TAMPERING,
    REPUDIATION,
    INFO_DISCLOSURE,
    DENIAL_OF_SERVICE,
    ELEVATION_OF_PRIVILEGE,
}

CRITICAL, HIGH, MEDIUM, LOW = "Critical", "High", "Medium", "Low"
_SEVERITY_RANK = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3}

# Zone names that mean "attacker-controlled". Matched case-insensitively as
# substrings so 'internet', 'public-internet' and 'Internet Zone' all hit.
UNTRUSTED_ZONE_HINTS = ("internet", "public", "external", "untrusted", "wan")
# Intentionally-exposed buffer zones between untrusted and internal.
SEMI_TRUSTED_ZONE_HINTS = ("dmz", "edge", "perimeter", "public-subnet")

SENSITIVE_CLASSIFICATIONS = {
    "pii",
    "phi",
    "pci",
    "secret",
    "secrets",
    "confidential",
    "restricted",
    "sensitive",
}
_TOP_SECRET = {"secret", "secrets", "restricted"}

PLAINTEXT_PROTOCOL_HINTS = ("http", "ftp", "telnet", "smtp", "ldap", "ws", "tcp", "plain")
ENCRYPTED_PROTOCOL_HINTS = ("https", "tls", "ssl", "wss", "sftp", "ssh", "mtls", "ftps", "ldaps")

# Datastores whose name/id look relational, so that untrusted input reaching
# them is worth flagging as SQL injection specifically (CWE-89) rather than
# as generic improper input validation (CWE-20).
SQLISH_HINTS = ("db", "sql", "postgres", "mysql", "maria", "oracle", "sqlite", "rds", "ledger")

AiEnricher = Callable[[SystemModel, list["Threat"]], list["Threat"]]

# generate_threats() accepts an already-parsed SystemModel (how pipeline.py
# calls it), a path to a SystemModel JSON file, or a raw dict.
ModelInput = Union[SystemModel, str, Path, dict]

GENERATOR_NAME = "threats.generate"
GENERATOR_VERSION = "1.0"


# --------------------------------------------------------------------------
# Small predicates over the model
# --------------------------------------------------------------------------


def _lower(value: Optional[str]) -> str:
    return (value or "").strip().lower()


def _matches(value: Optional[str], hints: tuple[str, ...]) -> bool:
    text = _lower(value)
    return any(hint in text for hint in hints)


def _is_untrusted_zone(zone: Optional[str]) -> bool:
    return _matches(zone, UNTRUSTED_ZONE_HINTS)


def _is_semi_trusted_zone(zone: Optional[str]) -> bool:
    return _matches(zone, SEMI_TRUSTED_ZONE_HINTS)


def _is_internal_zone(zone: Optional[str]) -> bool:
    return bool(_lower(zone)) and not _is_untrusted_zone(zone) and not _is_semi_trusted_zone(zone)


def _is_sensitive(flow: Flow) -> bool:
    return _lower(flow.data_classification) in SENSITIVE_CLASSIFICATIONS


def _is_plaintext(flow: Flow) -> bool:
    """True when we have positive evidence the flow is unencrypted."""
    if flow.encrypted is True:
        return False
    if flow.encrypted is False:
        return True
    protocol = _lower(flow.protocol)
    if not protocol:
        return False
    if _matches(protocol, ENCRYPTED_PROTOCOL_HINTS):
        return False
    return _matches(protocol, PLAINTEXT_PROTOCOL_HINTS)


def _encryption_unknown(flow: Flow) -> bool:
    """`encrypted is None` means unknown, not false — treat it as a gap."""
    if flow.encrypted is not None or _is_plaintext(flow):
        return False
    return not _matches(flow.protocol, ENCRYPTED_PROTOCOL_HINTS)


def _describe(flow: Flow, ctx: "_Context") -> str:
    """'f1: Web client -> API gateway' — used to anchor every title."""
    source = ctx.name_of(flow.source)
    target = ctx.name_of(flow.target)
    return f"{flow.id}: {source} -> {target}"


# --------------------------------------------------------------------------
# Analysis context
# --------------------------------------------------------------------------


@dataclass
class _Context:
    model: SystemModel
    nodes: dict[str, Node]
    zones: dict[str, str]
    inbound: dict[str, list[Flow]]
    outbound: dict[str, list[Flow]]
    resolved_flows: list[Flow]
    external_flows: list[Flow]
    exposed_node_ids: set[str]
    # node id -> shortest chain of flows carrying attacker-controlled input to it
    taint_paths: dict[str, list[Flow]]

    def name_of(self, node_id: str) -> str:
        node = self.nodes.get(node_id)
        return node.name if node else node_id

    def kind_of(self, node_id: str) -> Optional[NodeKind]:
        node = self.nodes.get(node_id)
        return node.kind if node else None

    def zone_of(self, node_id: str) -> str:
        return self.zones.get(node_id, "")

    def crosses_boundary(self, flow: Flow) -> bool:
        return self.zone_of(flow.source) != self.zone_of(flow.target)

    def is_external_facing(self, flow: Flow) -> bool:
        """One end is attacker-controlled, the other is ours."""
        source_untrusted = (
            self.kind_of(flow.source) is NodeKind.EXTERNAL or _is_untrusted_zone(self.zone_of(flow.source))
        )
        target_untrusted = (
            self.kind_of(flow.target) is NodeKind.EXTERNAL or _is_untrusted_zone(self.zone_of(flow.target))
        )
        return source_untrusted != target_untrusted


def _build_context(model: SystemModel) -> _Context:
    nodes = {node.id: node for node in model.nodes}

    # trust_zone on the Node is authoritative; trust boundary membership is a
    # fallback for models where the zone field was left blank.
    zones: dict[str, str] = {node_id: _lower(node.trust_zone) for node_id, node in nodes.items()}
    for boundary in model.trust_boundaries or []:
        for node_id in boundary.node_ids:
            if node_id in zones and not zones[node_id]:
                zones[node_id] = _lower(boundary.name or boundary.id)

    inbound: dict[str, list[Flow]] = {node_id: [] for node_id in nodes}
    outbound: dict[str, list[Flow]] = {node_id: [] for node_id in nodes}
    resolved: list[Flow] = []
    for flow in model.flows:
        # A flow pointing at a node that doesn't exist is a modelling bug, not
        # a threat. Skip it rather than raising or emitting dangling ids.
        if flow.source not in nodes or flow.target not in nodes:
            continue
        resolved.append(flow)
        outbound[flow.source].append(flow)
        inbound[flow.target].append(flow)

    ctx = _Context(
        model=model,
        nodes=nodes,
        zones=zones,
        inbound=inbound,
        outbound=outbound,
        resolved_flows=resolved,
        external_flows=[],
        exposed_node_ids=set(),
        taint_paths={},
    )

    ctx.external_flows = [flow for flow in resolved if ctx.is_external_facing(flow)]
    for flow in ctx.external_flows:
        for node_id in (flow.source, flow.target):
            if ctx.kind_of(node_id) is not NodeKind.EXTERNAL:
                ctx.exposed_node_ids.add(node_id)

    # Breadth-first taint propagation: attacker-controlled data entering at an
    # untrusted edge stays attacker-controlled as it is passed downstream, so
    # a store three hops in is still reachable with untrusted input.
    queue: list[str] = []
    for flow in ctx.external_flows:
        if ctx.kind_of(flow.target) is NodeKind.EXTERNAL or flow.target in ctx.taint_paths:
            continue
        ctx.taint_paths[flow.target] = [flow]
        queue.append(flow.target)

    while queue:
        current = queue.pop(0)
        for flow in outbound[current]:
            if flow.target in ctx.taint_paths or ctx.kind_of(flow.target) is NodeKind.EXTERNAL:
                continue
            ctx.taint_paths[flow.target] = ctx.taint_paths[current] + [flow]
            queue.append(flow.target)
    return ctx


def _threat(title: str, stride: str, cwe: Optional[str], severity: str, nodes: list[str]) -> Threat:
    # id is assigned once the whole set is sorted, in _finalise().
    unique_nodes = list(dict.fromkeys(node_id for node_id in nodes if node_id))
    return Threat(
        id="",
        title=title,
        stride_category=stride,
        cwe=cwe,
        severity=severity,
        affected_node_ids=unique_nodes,
    )


# --------------------------------------------------------------------------
# Rules (pytm / Threagile equivalents noted in each docstring)
# --------------------------------------------------------------------------


def _rule_spoofing_at_entry_point(ctx: _Context) -> list[Threat]:
    """pytm AA01 / Threagile 'missing-authentication': unauthenticated ingress."""
    threats: list[Threat] = []
    for flow in ctx.external_flows:
        target_id = flow.target
        if ctx.kind_of(target_id) is NodeKind.EXTERNAL:
            continue  # egress to a third party; spoofing of *us* isn't the issue
        label = _describe(flow, ctx)
        if flow.authenticated is False:
            threats.append(
                _threat(
                    f"Unauthenticated external caller can impersonate a legitimate client of "
                    f"{ctx.name_of(target_id)} ({label})",
                    SPOOFING,
                    "CWE-306",
                    HIGH,
                    [target_id],
                )
            )
        elif flow.authenticated is None:
            threats.append(
                _threat(
                    f"Authentication is unspecified on the external-facing flow into "
                    f"{ctx.name_of(target_id)} ({label}), so caller identity cannot be assured",
                    SPOOFING,
                    None,  # 'unknown' is a modelling gap, not a weakness class
                    MEDIUM,
                    [target_id],
                )
            )
    return threats


def _rule_tampering_in_transit(ctx: _Context) -> list[Threat]:
    """pytm 'INTeR' / Threagile 'unencrypted-communication': MITM on a boundary hop."""
    threats: list[Threat] = []
    for flow in ctx.resolved_flows:
        if not _is_plaintext(flow):
            continue
        if not (ctx.crosses_boundary(flow) or ctx.is_external_facing(flow)):
            continue
        protocol = flow.protocol or "no declared protocol"
        threats.append(
            _threat(
                f"Traffic on {_describe(flow, ctx)} crosses the "
                f"{ctx.zone_of(flow.source) or 'unknown'} -> {ctx.zone_of(flow.target) or 'unknown'} "
                f"boundary unencrypted ({protocol}) and can be modified in transit",
                TAMPERING,
                "CWE-345",
                HIGH if _is_sensitive(flow) else MEDIUM,
                [flow.source, flow.target],
            )
        )
    return threats


def _rule_disclosure_in_transit(ctx: _Context) -> list[Threat]:
    """pytm 'DS01': sensitive payload readable on the wire."""
    threats: list[Threat] = []
    for flow in ctx.resolved_flows:
        if not (_is_plaintext(flow) and _is_sensitive(flow)):
            continue
        classification = _lower(flow.data_classification)
        severity = CRITICAL if (classification in _TOP_SECRET or ctx.is_external_facing(flow)) else HIGH
        threats.append(
            _threat(
                f"{classification.upper()} data on {_describe(flow, ctx)} is transmitted in cleartext "
                f"and can be read by anyone on the path",
                INFO_DISCLOSURE,
                "CWE-319",
                severity,
                [flow.source, flow.target],
            )
        )
    return threats


def _rule_unknown_encryption(ctx: _Context) -> list[Threat]:
    """Threagile 'missing-tls' with unknown state: flag the gap, don't assume."""
    threats: list[Threat] = []
    for flow in ctx.resolved_flows:
        if not _encryption_unknown(flow):
            continue
        if not (ctx.crosses_boundary(flow) or _is_sensitive(flow)):
            continue
        threats.append(
            _threat(
                f"Encryption status of {_describe(flow, ctx)} is unknown "
                f"(classification: {_lower(flow.data_classification) or 'unspecified'}) "
                f"despite crossing a trust boundary — confirm transport security",
                INFO_DISCLOSURE,
                None,
                HIGH if _is_sensitive(flow) else LOW,
                [flow.source, flow.target],
            )
        )
    return threats


def _rule_repudiation_of_external_actions(ctx: _Context) -> list[Threat]:
    """pytm 'AC12'-style repudiation: no verified identity to attribute actions to."""
    threats: list[Threat] = []
    for flow in ctx.external_flows:
        if flow.authenticated is True:
            continue
        target_id = flow.target
        if ctx.kind_of(target_id) not in (NodeKind.PROCESS, NodeKind.DATASTORE):
            continue
        threats.append(
            _threat(
                f"Actions performed against {ctx.name_of(target_id)} via {_describe(flow, ctx)} "
                f"cannot be attributed to a verified caller, so a client can deny having made them",
                REPUDIATION,
                None,  # depends on logging, which this model doesn't capture
                MEDIUM,
                [target_id],
            )
        )
    return threats


def _rule_denial_of_service_at_entry(ctx: _Context) -> list[Threat]:
    """Threagile 'missing-rate-limiting': externally reachable compute."""
    threats: list[Threat] = []
    seen: set[str] = set()
    for flow in ctx.external_flows:
        target_id = flow.target
        if ctx.kind_of(target_id) is not NodeKind.PROCESS or target_id in seen:
            continue
        seen.add(target_id)
        threats.append(
            _threat(
                f"{ctx.name_of(target_id)} is reachable from "
                f"{ctx.zone_of(flow.source) or 'an untrusted zone'} ({_describe(flow, ctx)}) and can be "
                f"exhausted by request flooding without rate limiting",
                DENIAL_OF_SERVICE,
                "CWE-400",
                MEDIUM,
                [target_id],
            )
        )
    return threats


def _rule_elevation_into_internal_zone(ctx: _Context) -> list[Threat]:
    """Threagile 'unguarded-direct-datastore-access' / missing authorization."""
    threats: list[Threat] = []
    for flow in ctx.resolved_flows:
        source_zone, target_zone = ctx.zone_of(flow.source), ctx.zone_of(flow.target)
        if not _is_internal_zone(target_zone):
            continue

        reaches_internal_directly = _is_untrusted_zone(source_zone) or ctx.kind_of(flow.source) is NodeKind.EXTERNAL
        unauthorized_hop = flow.authenticated is False and source_zone != target_zone

        if reaches_internal_directly:
            threats.append(
                _threat(
                    f"{_describe(flow, ctx)} reaches the internal zone '{target_zone}' directly from "
                    f"'{source_zone or 'untrusted'}', bypassing any intermediate boundary control",
                    ELEVATION_OF_PRIVILEGE,
                    "CWE-862",
                    HIGH,
                    [flow.source, flow.target],
                )
            )
        elif unauthorized_hop:
            threats.append(
                _threat(
                    f"{_describe(flow, ctx)} enters internal zone '{target_zone}' from '{source_zone}' "
                    f"without authentication, so authorization cannot be enforced per caller",
                    ELEVATION_OF_PRIVILEGE,
                    "CWE-862",
                    HIGH,
                    [flow.target],
                )
            )
    return threats


def _rule_sensitive_data_at_rest(ctx: _Context) -> list[Threat]:
    """pytm 'DS05': datastore holding sensitive data with no evidence of encryption."""
    threats: list[Threat] = []
    for node_id, node in ctx.nodes.items():
        if node.kind is not NodeKind.DATASTORE:
            continue
        sensitive_flows = [flow for flow in ctx.inbound[node_id] if _is_sensitive(flow)]
        if not sensitive_flows:
            continue
        classifications = sorted({_lower(flow.data_classification) for flow in sensitive_flows})
        via = ", ".join(flow.id for flow in sensitive_flows)
        threats.append(
            _threat(
                f"{node.name} stores {'/'.join(classifications).upper()} data (received via {via}) in trust "
                f"zone '{ctx.zone_of(node_id) or 'unknown'}' with no evidence of encryption at rest",
                INFO_DISCLOSURE,
                "CWE-311",
                HIGH,
                [node_id],
            )
        )
    return threats


def _rule_unauthenticated_datastore_writes(ctx: _Context) -> list[Threat]:
    """Threagile 'unguarded-datastore-access': writes with no caller identity."""
    threats: list[Threat] = []
    for node_id, node in ctx.nodes.items():
        if node.kind is not NodeKind.DATASTORE:
            continue
        open_flows = [flow for flow in ctx.inbound[node_id] if flow.authenticated is False]
        if not open_flows:
            continue
        via = ", ".join(flow.id for flow in open_flows)
        sensitive = any(_is_sensitive(flow) for flow in open_flows)
        threats.append(
            _threat(
                f"Records in {node.name} can be written or altered over unauthenticated flow(s) {via}, "
                f"with no per-caller authorization check",
                TAMPERING,
                "CWE-862",
                HIGH if sensitive else MEDIUM,
                [node_id],
            )
        )
    return threats


def _rule_untrusted_input_reaches_datastore(ctx: _Context) -> list[Threat]:
    """
    Two-hop taint path: external actor -> process -> datastore.

    This is the rule that earns its keep for Person 4's Checkmarx filter —
    it only fires when there is an actual path from an untrusted source into
    a store, so it doesn't degenerate into 'SQL injection possible' on every
    datastore in the model.
    """
    threats: list[Threat] = []
    for node_id, node in ctx.nodes.items():
        if node.kind is not NodeKind.DATASTORE:
            continue
        path = ctx.taint_paths.get(node_id)
        if not path:
            continue  # no route from any untrusted origin: rule stays silent

        entry = path[0]
        writer_id = path[-1].source
        hops = " -> ".join(flow.id for flow in path)
        sqlish = _matches(node.id, SQLISH_HINTS) or _matches(node.name, SQLISH_HINTS)
        threats.append(
            _threat(
                f"Untrusted input from {ctx.name_of(entry.source)} reaches {node.name} via "
                f"{ctx.name_of(writer_id)} ({hops}); if it is not validated or parameterised on the way "
                f"it can be interpreted as {'query syntax' if sqlish else 'command or query data'}",
                TAMPERING,
                "CWE-89" if sqlish else "CWE-20",
                HIGH if entry.authenticated is not True else MEDIUM,
                [writer_id, node_id],
            )
        )
    return threats


def _rule_exposure_backstop(ctx: _Context, existing: list[Threat]) -> list[Threat]:
    """
    Definition-of-done guarantee: every node with an external-facing flow ends
    up with at least one threat, even if no specific rule matched it.
    """
    covered = {node_id for threat in existing for node_id in threat.affected_node_ids}
    threats: list[Threat] = []
    for node_id in sorted(ctx.exposed_node_ids - covered):
        node = ctx.nodes[node_id]
        flow = next(
            flow for flow in ctx.external_flows if node_id in (flow.source, flow.target)
        )
        peer = flow.source if flow.target == node_id else flow.target
        threats.append(
            _threat(
                f"{node.name} is an external-facing {node.kind.value} on the "
                f"{ctx.zone_of(peer) or 'untrusted'} -> {ctx.zone_of(node_id) or 'unknown'} boundary "
                f"({_describe(flow, ctx)}) and is directly reachable by an attacker",
                SPOOFING,
                None,
                MEDIUM,
                [node_id],
            )
        )
    return threats


_RULES = (
    _rule_spoofing_at_entry_point,
    _rule_tampering_in_transit,
    _rule_disclosure_in_transit,
    _rule_unknown_encryption,
    _rule_repudiation_of_external_actions,
    _rule_denial_of_service_at_entry,
    _rule_elevation_into_internal_zone,
    _rule_sensitive_data_at_rest,
    _rule_unauthenticated_datastore_writes,
    _rule_untrusted_input_reaches_datastore,
)


# --------------------------------------------------------------------------
# Validation, dedupe, ordering
# --------------------------------------------------------------------------


def _is_valid(threat: Threat, ctx: _Context) -> bool:
    """Reject anything malformed — the main guard against hallucinated nodes."""
    if not isinstance(threat, Threat):
        return False
    if not threat.title or threat.stride_category not in STRIDE_CATEGORIES:
        return False
    if not threat.affected_node_ids:
        return False
    if any(node_id not in ctx.nodes for node_id in threat.affected_node_ids):
        return False
    if threat.cwe is not None and not str(threat.cwe).upper().startswith("CWE-"):
        return False
    return True


def _finalise(threats: list[Threat], ctx: _Context) -> list[Threat]:
    best: dict[tuple, Threat] = {}
    for threat in threats:
        if not _is_valid(threat, ctx):
            continue
        threat.severity = threat.severity if threat.severity in _SEVERITY_RANK else MEDIUM
        threat.cwe = str(threat.cwe).upper() if threat.cwe else None
        key = (threat.stride_category, threat.title, tuple(sorted(threat.affected_node_ids)))
        current = best.get(key)
        if current is None or _SEVERITY_RANK[threat.severity] < _SEVERITY_RANK[current.severity]:
            best[key] = threat

    ordered = sorted(
        best.values(),
        key=lambda t: (_SEVERITY_RANK[t.severity], t.stride_category, t.affected_node_ids[0], t.title),
    )
    for index, threat in enumerate(ordered, start=1):
        threat.id = f"THREAT-{index:03d}"
    return ordered


# --------------------------------------------------------------------------
# JSON I/O
# --------------------------------------------------------------------------


def load_system_model(source: Union[str, Path, dict]) -> SystemModel:
    """Read a SystemModel from a .json file path (or an already-parsed dict)."""
    if isinstance(source, dict):
        return SystemModel.model_validate(source)

    path = Path(source)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise FileNotFoundError(f"SystemModel JSON not found: {path}") from None
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path} is not valid JSON: {exc}") from exc
    return SystemModel.model_validate(raw)


def threat_to_dict(threat: Threat) -> dict[str, Any]:
    """Field names match the Threat dataclass exactly — no renaming on export."""
    return asdict(threat)


def threats_to_document(
    threats: list[Threat],
    model: Optional[SystemModel] = None,
    *,
    include_generated_at: bool = True,
) -> dict[str, Any]:
    """
    Build the JSON document written to disk.

    `metadata.cwes` is a de-duplicated, sorted list of every CWE in the run —
    Person 4 can read that one field straight into the Checkmarx query filter
    without walking the threat list.

    Set include_generated_at=False for byte-stable output when diffing against
    a golden file in tests.
    """
    metadata: dict[str, Any] = {
        "generator": f"{GENERATOR_NAME}/{GENERATOR_VERSION}",
        "threat_count": len(threats),
        "cwes": sorted({threat.cwe for threat in threats if threat.cwe}),
        "counts_by_severity": {
            severity: sum(1 for threat in threats if threat.severity == severity)
            for severity in (CRITICAL, HIGH, MEDIUM, LOW)
        },
        "counts_by_stride": {
            category: sum(1 for threat in threats if threat.stride_category == category)
            for category in sorted(STRIDE_CATEGORIES)
        },
    }
    if include_generated_at:
        metadata["generated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if model is not None:
        metadata["system_model"] = {
            "title": model.metadata.title,
            "version": model.metadata.version,
            "source": model.metadata.source,
            "node_count": len(model.nodes),
            "flow_count": len(model.flows),
        }
    return {"metadata": metadata, "threats": [threat_to_dict(threat) for threat in threats]}


def write_threats(
    threats: list[Threat],
    output_path: Union[str, Path],
    model: Optional[SystemModel] = None,
    *,
    include_generated_at: bool = True,
) -> Path:
    """Write the threat list to a .json file, creating parent dirs as needed."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    document = threats_to_document(threats, model, include_generated_at=include_generated_at)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return path


def load_threats(source: Union[str, Path]) -> list[Threat]:
    """Read back a threats .json file — round-trips with write_threats()."""
    document = json.loads(Path(source).read_text(encoding="utf-8"))
    return [Threat(**entry) for entry in document.get("threats", [])]


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


def generate_threats(
    model: ModelInput,
    *,
    output_path: Optional[Union[str, Path]] = None,
    ai_enricher: Optional[AiEnricher] = None,
    include_generated_at: bool = True,
) -> list[Threat]:
    """
    Rule-based STRIDE matching (pytm/Threagile rule reuse), with optional AI
    enrichment for anything system-specific.

    `model` may be a SystemModel (how pipeline.py calls it), a path to a
    SystemModel .json file, or a dict. Pass `output_path` to also write the
    result to a .json file. The return value is always the in-memory list, so
    the in-pipeline call site is unaffected either way.

    Deterministic and offline by default. Whatever `ai_enricher` returns is
    validated against the real node ids before being merged, and enricher
    failures are swallowed so a flaky provider can never break the pipeline.
    """
    if not isinstance(model, SystemModel):
        model = load_system_model(model)

    ctx = _build_context(model)

    threats: list[Threat] = []
    for rule in _RULES:
        threats.extend(rule(ctx))
    threats.extend(_rule_exposure_backstop(ctx, threats))

    if ai_enricher is not None:
        try:
            extra = ai_enricher(model, list(threats)) or []
        except Exception:  # enrichment is best-effort; rules are the contract
            extra = []
        threats.extend(extra)

    finalised = _finalise(threats, ctx)

    if output_path is not None:
        write_threats(finalised, output_path, model, include_generated_at=include_generated_at)

    return finalised


def main(argv: Optional[list[str]] = None) -> int:
    """
    CLI: python -m threats.generate <input.json> [-o <output.json>]

    Example:
        python -m threats.generate data/sample_system_model.json -o out/threats.json
    """
    import argparse

    parser = argparse.ArgumentParser(
        prog="threats.generate",
        description="Generate a STRIDE threat list from a SystemModel JSON file.",
    )
    parser.add_argument(
        "input",
        nargs="?",
        default="data/sample_system_model.json",
        help="Path to the SystemModel .json file (default: data/sample_system_model.json)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="out/threats.json",
        help="Path to write the threat list .json (default: out/threats.json)",
    )
    parser.add_argument(
        "--stdout",
        action="store_true",
        help="Print the JSON document instead of writing a file",
    )
    parser.add_argument(
        "--no-timestamp",
        action="store_true",
        help="Omit metadata.generated_at for byte-stable output",
    )
    args = parser.parse_args(argv)

    system_model = load_system_model(args.input)
    threats = generate_threats(system_model)
    document = threats_to_document(threats, system_model, include_generated_at=not args.no_timestamp)

    if args.stdout:
        print(json.dumps(document, indent=2))
        return 0

    written = write_threats(
        threats, args.output, system_model, include_generated_at=not args.no_timestamp
    )
    for threat in threats:
        print(
            f"{threat.id} [{threat.severity:<8}] {threat.stride_category:<24} "
            f"{threat.cwe or '-':<8} {threat.affected_node_ids} {threat.title}"
        )
    print(f"\n{len(threats)} threat(s) -> {written}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())