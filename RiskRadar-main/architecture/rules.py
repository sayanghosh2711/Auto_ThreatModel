"""
Owned by: Person 2 (Architecture)

THE RULE CATALOG
================
This file is JUST the rules. score.py runs them; this file defines them.
They're split apart on purpose: adding a new rule should mean adding one
small function here, never editing the engine.

WHERE THESE RULES COME FROM (and why there aren't 40 of them)
--------------------------------------------------------------
Real rule engines have more rules because their data model has more
fields. Threagile's connection model records VPN usage, IP filtering,
read-only status, a 7-level authentication strength enum, authorization
level, and cloud-provider tags. Our Flow has six fields: protocol,
encrypted, authenticated, data_classification, source, target.

So every rule below is one that can be honestly decided from those six
fields plus node kind and trust zone. We deliberately do NOT include
checks we can't actually evaluate (circuit breakers, log sanitization,
secret vaults, login-attempt limits) - a rule that always answers
"unknown" inflates the rule count without telling you anything true.
See docs/schema-extension-proposal.md for what more fields would unlock.

Sources cited per rule:
  microSecEnD R1/R2/R7/R8 - https://tuhh-softsec.github.io/microSecEnD/rules.html
  OWASP ASVS             - application security verification standard
  Threagile              - trust-boundary-crossing risk concepts
  Microservice smells    - shared-database antipattern
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional

from schemas.system_model import Flow, NodeKind, SystemModel

# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------
# NOTE FOR THE TEAM: RuleResult keeps its original three fields
# (rule_id, passed, reason) exactly as specified in the walking skeleton.
# `severity`, `reference` and `origin` are ADDED with defaults, so any
# existing code doing RuleResult(rule_id, passed, reason) still works
# unchanged. This is additive, not a breaking change.


@dataclass
class RuleResult:
    rule_id: str
    passed: bool
    reason: str
    severity: str = "medium"          # low | medium | high | critical
    reference: str = ""               # where this rule comes from
    origin: str = "deterministic"     # deterministic | ai-suggested


# ---------------------------------------------------------------------------
# Trust zone ordering. Higher number == more trusted / deeper inside.
# Unknown zone names return None, and rules that need ordering skip them
# rather than guessing.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Trust zone resolution.
#
# We CANNOT require customers to name their zones our way. Real diagrams say
# "Prod VPC", "Corporate Network", "Zone 3", "DMZ / Perimeter", or nothing
# recognisable at all. So zone trust levels are resolved in three passes:
#
#   1. Keyword match against known synonyms, after normalising case,
#      punctuation and separators ("Internal Network" -> internal).
#   2. If that fails, INFER the level from the shape of the diagram: a zone
#      holding an external actor is outside; a zone outsiders reach directly
#      is a perimeter; a zone reachable only via another zone is deeper in.
#      This works on any name, including "Zone 3".
#   3. If even that is impossible (an isolated zone), fall back to treating
#      it as internal - and SAY SO, via the ZONE-vocabulary rule below.
#
# Higher number == more trusted / deeper inside.
# ---------------------------------------------------------------------------
TRUST_LEVELS: dict[str, int] = {
    "internet": 0, "public": 0, "external": 0, "untrusted": 0, "wan": 0,
    "outside": 0, "third party": 0, "thirdparty": 0, "customer": 0,
    "dmz": 1, "perimeter": 1, "edge": 1, "frontend": 1, "public subnet": 1,
    "internal": 2, "private": 2, "trusted": 2, "backend": 2, "corporate": 2,
    "intranet": 2, "lan": 2, "prod": 2, "production": 2, "vpc": 2,
    "private subnet": 2, "app": 2, "application": 2,
    "restricted": 3, "secure": 3, "vault": 3, "pci": 3, "regulated": 3,
    "data": 3, "database": 3, "cde": 3, "sensitive": 3,
}

LEVEL_NAMES = {0: "outside", 1: "perimeter", 2: "internal", 3: "restricted"}


def _normalize_zone(zone: str) -> str:
    """Lowercase, and turn separators into spaces, so 'Prod-VPC_1' and
    'prod vpc 1' normalise the same way."""
    out = []
    for ch in zone.lower().strip():
        out.append(ch if ch.isalnum() or ch == " " else " ")
    return " ".join("".join(out).split())


def _level_by_name(zone: str) -> Optional[int]:
    """Keyword match. Longest keyword wins, so 'public subnet' beats
    'public' and lands on perimeter rather than outside."""
    norm = _normalize_zone(zone)
    if not norm:
        return None
    if norm in TRUST_LEVELS:
        return TRUST_LEVELS[norm]
    best: Optional[int] = None
    best_len = 0
    words = set(norm.split())
    for keyword, level in TRUST_LEVELS.items():
        matched = keyword in words if " " not in keyword else keyword in norm
        if matched and len(keyword) > best_len:
            best, best_len = level, len(keyword)
    return best


def _infer_levels_from_topology(model: SystemModel,
                                known: dict[str, Optional[int]]) -> dict[str, int]:
    """Work out a level for zones whose names we didn't recognise, using
    how far they sit from the outside world.

    A zone containing an external actor is outside (0). A zone an external
    actor reaches directly is a perimeter (1). Anything further in is
    internal (2). Isolated zones default to internal.
    """
    inferred: dict[str, int] = {}
    unknown = [z for z, lvl in known.items() if lvl is None]
    if not unknown:
        return inferred

    zone_of = {n.id: n.trust_zone for n in model.nodes}
    external_ids = {n.id for n in model.nodes if n.kind == NodeKind.EXTERNAL}

    # Breadth-first hop count from any external node, following flows
    # in either direction (an arrow's direction doesn't change adjacency).
    adjacency: dict[str, set[str]] = {n.id: set() for n in model.nodes}
    for f in model.flows:
        if f.source in adjacency and f.target in adjacency:
            adjacency[f.source].add(f.target)
            adjacency[f.target].add(f.source)

    hops: dict[str, int] = {nid: 0 for nid in external_ids}
    frontier = list(external_ids)
    while frontier:
        nxt = []
        for nid in frontier:
            for neighbour in adjacency.get(nid, ()):
                if neighbour not in hops:
                    hops[neighbour] = hops[nid] + 1
                    nxt.append(neighbour)
        frontier = nxt

    for zone in unknown:
        members = [nid for nid, z in zone_of.items() if z == zone]
        if any(nid in external_ids for nid in members):
            inferred[zone] = 0
            continue
        distances = [hops[nid] for nid in members if nid in hops]
        if not distances:
            inferred[zone] = 2          # isolated - assume internal
        elif min(distances) <= 1:
            inferred[zone] = 1          # directly reachable from outside
        else:
            inferred[zone] = 2          # behind at least one other hop
    return inferred


# Small cache so repeated rules don't redo the graph walk. Keyed by a
# fingerprint of the parts of the model that affect the answer.
_zone_cache: dict[tuple, tuple[dict[str, int], dict[str, str]]] = {}


def resolve_zones(model: SystemModel) -> tuple[dict[str, int], dict[str, str]]:
    """Return (zone -> level, zone -> how it was decided).

    'how' is one of 'name' (recognised the name) or 'inferred' (worked it
    out from the diagram's shape). Rules use the level; the
    ZONE-vocabulary rule reports the inferred ones so nothing is silent.
    """
    fingerprint = (
        tuple(sorted((n.id, n.kind.value, n.trust_zone) for n in model.nodes)),
        tuple(sorted((f.source, f.target) for f in model.flows)),
    )
    if fingerprint in _zone_cache:
        return _zone_cache[fingerprint]

    zones = {n.trust_zone for n in model.nodes}
    by_name: dict[str, Optional[int]] = {z: _level_by_name(z) for z in zones}
    inferred = _infer_levels_from_topology(model, by_name)

    levels: dict[str, int] = {}
    how: dict[str, str] = {}
    for zone in zones:
        if by_name[zone] is not None:
            levels[zone], how[zone] = by_name[zone], "name"
        else:
            levels[zone], how[zone] = inferred.get(zone, 2), "inferred"

    _zone_cache[fingerprint] = (levels, how)
    return levels, how


SENSITIVE_CLASSIFICATIONS = {"pii", "secret", "phi", "pci", "confidential"}

# Protocols that are plaintext / deprecated by name.
WEAK_PROTOCOLS = {
    "http": "HTTPS", "ftp": "FTPS", "telnet": "SSH", "smtp": "SMTPS",
    "snmpv1": "SNMPv3", "snmpv2": "SNMPv3", "ldap": "LDAPS",
    "tcp": "mTLS", "udp": "DTLS", "rsh": "SSH", "pop3": "POP3S",
    "imap": "IMAPS", "ws": "WSS", "amqp": "AMQPS",
}


# ---------------------------------------------------------------------------
# Rule registry
# ---------------------------------------------------------------------------
@dataclass
class Rule:
    """One check. `fn` returns a list of RuleResult (passes AND failures)."""
    id: str
    title: str
    category: str
    severity: str
    reference: str
    fn: Callable[[SystemModel, "Rule"], list[RuleResult]]
    auto_fix: str = "none"   # none | encrypt | authenticate | protocol


REGISTRY: list[Rule] = []


def rule(id: str, title: str, category: str, severity: str, reference: str,
         auto_fix: str = "none"):
    """Decorator: registers a check function in the catalog."""
    def wrap(fn):
        REGISTRY.append(Rule(id, title, category, severity, reference, fn, auto_fix))
        return fn
    return wrap


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _kind(model: SystemModel, node_id: str) -> Optional[NodeKind]:
    node = model.node_by_id(node_id)
    return node.kind if node else None


def _is_external(model: SystemModel, node_id: str) -> bool:
    return _kind(model, node_id) == NodeKind.EXTERNAL


def _is_datastore(model: SystemModel, node_id: str) -> bool:
    return _kind(model, node_id) == NodeKind.DATASTORE


def _is_process(model: SystemModel, node_id: str) -> bool:
    return _kind(model, node_id) == NodeKind.PROCESS


def _zone(model: SystemModel, node_id: str) -> Optional[str]:
    node = model.node_by_id(node_id)
    return node.trust_zone if node else None


def _level(model: SystemModel, zone: Optional[str]) -> Optional[int]:
    """Trust level for a zone, resolved by name or inferred from topology.
    Returns None only if the zone is missing entirely."""
    if zone is None:
        return None
    levels, _ = resolve_zones(model)
    return levels.get(zone)


def _desc(model: SystemModel, flow: Flow) -> str:
    src = model.node_by_id(flow.source)
    dst = model.node_by_id(flow.target)
    return f"{src.name if src else flow.source} -> {dst.name if dst else flow.target}"


def _ok(r: Rule, subject: str, reason: str) -> RuleResult:
    return RuleResult(f"{r.id}:{subject}" if subject else r.id, True, reason,
                      r.severity, r.reference)


def _bad(r: Rule, subject: str, reason: str) -> RuleResult:
    return RuleResult(f"{r.id}:{subject}" if subject else r.id, False, reason,
                      r.severity, r.reference)


def _crosses_boundary(model: SystemModel, f: Flow) -> bool:
    zs, zt = _zone(model, f.source), _zone(model, f.target)
    return zs is not None and zt is not None and zs.lower() != zt.lower()


# ===========================================================================
# CATEGORY 1 - ENTRY POINT & GATEWAY  (microSecEnD R1)
# ===========================================================================
@rule("R1-single-entry-point", "Single entry point for external traffic",
      "entry-point", "high", "microSecEnD R1")
def _single_entry(model: SystemModel, r: Rule) -> list[RuleResult]:
    targets = {f.target for f in model.flows if _is_external(model, f.source)}
    if not targets:
        return []
    if len(targets) == 1:
        return [_ok(r, "", f"All external traffic enters through one point: "
                            f"{next(iter(targets))}.")]
    return [_bad(r, "", f"External traffic enters at {len(targets)} different places "
                        f"({', '.join(sorted(targets))}) instead of one gateway. "
                        f"Consistent authentication, rate limiting and logging are "
                        f"much harder to enforce across several front doors.")]


@rule("R1-no-direct-external-to-datastore", "No direct external access to a datastore",
      "entry-point", "critical", "microSecEnD R1")
def _no_direct_datastore(model: SystemModel, r: Rule) -> list[RuleResult]:
    out = []
    for f in model.flows:
        if _is_external(model, f.source):
            if _is_datastore(model, f.target):
                out.append(_bad(r, f.id, f"Flow {f.id} ({_desc(model, f)}) lets an "
                                         f"outside actor reach storage directly, with no "
                                         f"service in between to validate the request."))
            else:
                out.append(_ok(r, f.id, f"Flow {f.id} ({_desc(model, f)}) does not reach "
                                        f"a datastore directly."))
    return out


@rule("R1-external-auth-documented", "External flows state their auth position",
      "entry-point", "medium", "microSecEnD R1 / ASVS",
      auto_fix="authenticate")
def _external_auth_documented(model: SystemModel, r: Rule) -> list[RuleResult]:
    out = []
    for f in model.flows:
        if _is_external(model, f.source):
            if f.authenticated is None:
                out.append(_bad(r, f.id, f"Flow {f.id} ({_desc(model, f)}) never records "
                                         f"whether it is authenticated. Anonymous access "
                                         f"may be intentional, but it should be a written "
                                         f"decision rather than a blank field."))
            else:
                out.append(_ok(r, f.id, f"Flow {f.id} ({_desc(model, f)}) records its "
                                        f"authentication position "
                                        f"(authenticated={f.authenticated})."))
    return out


# ===========================================================================
# CATEGORY 2 - AUTHENTICATION  (microSecEnD R2, Threagile, zero-trust)
# ===========================================================================
@rule("R2-service-to-service-auth", "Services authenticate each other",
      "authentication", "high", "microSecEnD R2", auto_fix="authenticate")
def _service_auth(model: SystemModel, r: Rule) -> list[RuleResult]:
    out = []
    for f in model.flows:
        if _is_process(model, f.source) and _is_process(model, f.target):
            if f.authenticated:
                out.append(_ok(r, f.id, f"Flow {f.id} ({_desc(model, f)}) is "
                                        f"authenticated service-to-service traffic."))
            else:
                out.append(_bad(r, f.id, f"Flow {f.id} ({_desc(model, f)}) is service-to-"
                                         f"service traffic that isn't authenticated. A "
                                         f"service that gets onto the network should still "
                                         f"have to prove who it is."))
    return out


@rule("TB-crossing-authenticated", "Trust-boundary crossings are authenticated",
      "authentication", "high", "Threagile trust-boundary risk",
      auto_fix="authenticate")
def _boundary_auth(model: SystemModel, r: Rule) -> list[RuleResult]:
    out = []
    for f in model.flows:
        if _crosses_boundary(model, f):
            zs, zt = _zone(model, f.source), _zone(model, f.target)
            # A flow that only carries public data is legitimately anonymous
            # (a public browse or health endpoint). Requiring auth on
            # everything would be a false positive, so we record it as an
            # intentional exemption rather than a failure.
            if (f.data_classification or "").lower() == "public" and not f.authenticated:
                out.append(_ok(r, f.id, f"Flow {f.id} ({_desc(model, f)}) is "
                                        f"unauthenticated but only carries public data, "
                                        f"which is a legitimate design choice. Confirm "
                                        f"nothing sensitive is ever returned on it."))
            elif f.authenticated:
                out.append(_ok(r, f.id, f"Flow {f.id} ({_desc(model, f)}) crosses "
                                        f"{zs} -> {zt} and is authenticated."))
            else:
                out.append(_bad(r, f.id, f"Flow {f.id} ({_desc(model, f)}) crosses from "
                                         f"the {zs} zone into the {zt} zone without "
                                         f"authentication. Trust boundaries are exactly "
                                         f"where identity should be re-checked."))
    return out


@rule("TB-no-inbound-privilege-jump", "No unprotected jump into a more trusted zone",
      "authentication", "critical", "Threagile / NIST zero-trust",
      auto_fix="encrypt")
def _privilege_jump(model: SystemModel, r: Rule) -> list[RuleResult]:
    out = []
    for f in model.flows:
        ls, lt = _level(model, _zone(model, f.source)), _level(model, _zone(model, f.target))
        if ls is None or lt is None or lt <= ls:
            continue
        # Public-data flows are allowed to be anonymous (see above), but
        # they must still be encrypted.
        public_ok = (f.data_classification or "").lower() == "public"
        auth_ok = bool(f.authenticated) or public_ok
        if f.encrypted and auth_ok:
            note = " (anonymous, but public data only)" if public_ok and not f.authenticated else ""
            out.append(_ok(r, f.id, f"Flow {f.id} ({_desc(model, f)}) moves inward to a "
                                    f"more trusted zone and is protected{note}."))
        else:
            out.append(_bad(r, f.id, f"Flow {f.id} ({_desc(model, f)}) moves from a less "
                                     f"trusted zone into a more trusted one without full "
                                     f"protection (encrypted={f.encrypted}, "
                                     f"authenticated={f.authenticated}). This is the "
                                     f"direction attackers travel."))
    return out


# ===========================================================================
# CATEGORY 3 - ENCRYPTION  (microSecEnD R7/R8)
# ===========================================================================
@rule("R7-external-traffic-encrypted", "External traffic is encrypted",
      "encryption", "critical", "microSecEnD R7", auto_fix="encrypt")
def _external_encrypted(model: SystemModel, r: Rule) -> list[RuleResult]:
    out = []
    for f in model.flows:
        if _is_external(model, f.source) or _is_external(model, f.target):
            if f.encrypted:
                out.append(_ok(r, f.id, f"Flow {f.id} ({_desc(model, f)}) crossing the "
                                        f"system edge is encrypted."))
            else:
                why = "is explicitly unencrypted" if f.encrypted is False else \
                      "does not record whether it is encrypted"
                out.append(_bad(r, f.id, f"Flow {f.id} ({_desc(model, f)}) crosses the "
                                         f"system edge and {why}. Anyone on the network "
                                         f"path can read or alter it."))
    return out


@rule("R8-internal-traffic-encrypted", "Internal service traffic is encrypted",
      "encryption", "high", "microSecEnD R8", auto_fix="encrypt")
def _internal_encrypted(model: SystemModel, r: Rule) -> list[RuleResult]:
    out = []
    for f in model.flows:
        if not _is_external(model, f.source) and not _is_external(model, f.target):
            if f.encrypted:
                out.append(_ok(r, f.id, f"Internal flow {f.id} ({_desc(model, f)}) is "
                                        f"encrypted."))
            else:
                why = "is explicitly unencrypted" if f.encrypted is False else \
                      "does not record whether it is encrypted"
                out.append(_bad(r, f.id, f"Internal flow {f.id} ({_desc(model, f)}) {why}. "
                                         f"'Inside the firewall' is not a security "
                                         f"control - a single compromised service can "
                                         f"read everything on the wire."))
    return out


@rule("PROTO-no-weak-protocol", "No plaintext or deprecated protocols",
      "encryption", "high", "OWASP ASVS V9 / Threagile", auto_fix="protocol")
def _weak_protocol(model: SystemModel, r: Rule) -> list[RuleResult]:
    out = []
    for f in model.flows:
        if not f.protocol:
            continue
        p = f.protocol.strip().lower()
        if p in WEAK_PROTOCOLS:
            out.append(_bad(r, f.id, f"Flow {f.id} ({_desc(model, f)}) uses {f.protocol}, "
                                     f"which carries data in the clear. Use "
                                     f"{WEAK_PROTOCOLS[p]} instead."))
        else:
            out.append(_ok(r, f.id, f"Flow {f.id} ({_desc(model, f)}) uses {f.protocol}, "
                                    f"not a known plaintext protocol."))
    return out


# ===========================================================================
# CATEGORY 4 - DATA PROTECTION  (OWASP ASVS)
# ===========================================================================
@rule("ASVS-sensitive-data-protection", "Sensitive data is encrypted and authenticated",
      "data", "critical", "OWASP ASVS V6/V9", auto_fix="encrypt+authenticate")
def _sensitive_data(model: SystemModel, r: Rule) -> list[RuleResult]:
    out = []
    for f in model.flows:
        c = (f.data_classification or "").lower()
        if c not in SENSITIVE_CLASSIFICATIONS:
            continue
        if f.encrypted and f.authenticated:
            out.append(_ok(r, f.id, f"Flow {f.id} ({_desc(model, f)}) carries {c} data "
                                    f"and is both encrypted and authenticated."))
        else:
            missing = []
            if not f.encrypted:
                missing.append("encryption")
            if not f.authenticated:
                missing.append("authentication")
            out.append(_bad(r, f.id, f"Flow {f.id} ({_desc(model, f)}) carries {c} data "
                                     f"but is missing {' and '.join(missing)}. This is the "
                                     f"data an attacker is actually after, and likely the "
                                     f"data a regulator will ask about."))
    return out


@rule("DATA-no-sensitive-egress", "Sensitive data does not flow outward",
      "data", "critical", "OWASP ASVS V6 / data-egress control")
def _sensitive_egress(model: SystemModel, r: Rule) -> list[RuleResult]:
    out = []
    for f in model.flows:
        c = (f.data_classification or "").lower()
        if c not in SENSITIVE_CLASSIFICATIONS:
            continue
        ls, lt = _level(model, _zone(model, f.source)), _level(model, _zone(model, f.target))
        if ls is None or lt is None or lt >= ls:
            continue
        out.append(_bad(r, f.id, f"Flow {f.id} ({_desc(model, f)}) moves {c} data from the "
                                 f"{_zone(model, f.source)} zone out to the less trusted "
                                 f"{_zone(model, f.target)} zone. Confirm this egress is "
                                 f"intended, minimised and logged."))
    if not out:
        out.append(_ok(r, "", "No sensitive data flows outward into a less trusted zone."))
    return out


@rule("DATA-classification-documented", "Every flow declares what data it carries",
      "data", "low", "OWASP ASVS V6 (data classification)")
def _classification_documented(model: SystemModel, r: Rule) -> list[RuleResult]:
    out = []
    for f in model.flows:
        if f.data_classification:
            out.append(_ok(r, f.id, f"Flow {f.id} declares data classification "
                                    f"'{f.data_classification}'."))
        else:
            out.append(_bad(r, f.id, f"Flow {f.id} ({_desc(model, f)}) doesn't say what "
                                     f"kind of data it carries, so its risk can't be "
                                     f"assessed. Someone who knows the system needs to "
                                     f"label it."))
    return out


@rule("PROTO-documented", "Every flow declares a protocol",
      "data", "low", "modelling completeness")
def _protocol_documented(model: SystemModel, r: Rule) -> list[RuleResult]:
    out = []
    for f in model.flows:
        if f.protocol:
            out.append(_ok(r, f.id, f"Flow {f.id} declares protocol '{f.protocol}'."))
        else:
            out.append(_bad(r, f.id, f"Flow {f.id} ({_desc(model, f)}) has no protocol "
                                     f"recorded, so we can't tell whether it's a safe one."))
    return out


# ===========================================================================
# CATEGORY 5 - ZONE PLACEMENT
# ===========================================================================
@rule("ZONE-datastore-not-exposed", "Datastores live in an internal zone",
      "placement", "critical", "defence in depth / Threagile")
def _datastore_placement(model: SystemModel, r: Rule) -> list[RuleResult]:
    out = []
    for n in model.nodes:
        if n.kind != NodeKind.DATASTORE:
            continue
        lvl = _level(model, n.trust_zone)
        if lvl is None:
            continue
        if lvl <= 1:
            out.append(_bad(r, n.id, f"Datastore '{n.name}' sits in the '{n.trust_zone}' "
                                     f"zone, which is exposed. Storage belongs in an "
                                     f"internal zone behind a service."))
        else:
            out.append(_ok(r, n.id, f"Datastore '{n.name}' is in the internal-side zone "
                                    f"'{n.trust_zone}'."))
    return out


@rule("ZONE-external-not-internal", "External actors are not placed inside",
      "placement", "high", "modelling correctness")
def _external_placement(model: SystemModel, r: Rule) -> list[RuleResult]:
    out = []
    for n in model.nodes:
        if n.kind != NodeKind.EXTERNAL:
            continue
        lvl = _level(model, n.trust_zone)
        if lvl is None:
            continue
        if lvl >= 2:
            out.append(_bad(r, n.id, f"External actor '{n.name}' is placed in the "
                                     f"'{n.trust_zone}' zone. Either the diagram is wrong, "
                                     f"or an outside party genuinely sits inside your "
                                     f"trusted network - both are worth resolving."))
        else:
            out.append(_ok(r, n.id, f"External actor '{n.name}' is correctly outside, in "
                                    f"'{n.trust_zone}'."))
    return out


@rule("ZONE-vocabulary", "Trust zone names were understood",
      "placement", "low", "modelling transparency")
def _zone_vocabulary(model: SystemModel, r: Rule) -> list[RuleResult]:
    """We don't require customers to name zones our way - unrecognised
    names get a level inferred from the diagram's shape instead. But an
    inference is a guess, so it is reported here rather than applied
    silently. If the guess is wrong, every zone-based finding below it is
    also wrong, so this is worth a human glance."""
    levels, how = resolve_zones(model)
    out = []
    for zone in sorted(levels):
        level_name = LEVEL_NAMES.get(levels[zone], "internal")
        if how[zone] == "name":
            out.append(_ok(r, zone, f"Zone '{zone}' was recognised as "
                                    f"{level_name} from its name."))
        else:
            out.append(_bad(r, zone, f"Zone '{zone}' isn't a name we recognise, so it "
                                     f"was treated as '{level_name}' based on where it "
                                     f"sits in the diagram. Confirm that's right - if "
                                     f"it isn't, the zone-based findings for this area "
                                     f"will be wrong too."))
    return out


@rule("ZONE-declared-consistent", "Node trust_zone matches the declared boundaries",
      "placement", "medium", "modelling consistency")
def _zone_consistency(model: SystemModel, r: Rule) -> list[RuleResult]:
    if not model.trust_boundaries:
        return [_ok(r, "", "No trust boundaries declared, nothing to cross-check.")]
    membership: dict[str, str] = {}
    for tb in model.trust_boundaries:
        for nid in tb.node_ids:
            membership[nid] = tb.name
    out = []
    for n in model.nodes:
        declared = membership.get(n.id)
        if declared is None:
            out.append(_bad(r, n.id, f"Node '{n.name}' says it's in trust zone "
                                     f"'{n.trust_zone}' but isn't listed inside any "
                                     f"declared trust boundary."))
        elif declared.strip().lower() != n.trust_zone.strip().lower():
            out.append(_bad(r, n.id, f"Node '{n.name}' says trust_zone='{n.trust_zone}' "
                                     f"but is listed under boundary '{declared}'. These "
                                     f"disagree, so downstream rules may judge it wrongly."))
        else:
            out.append(_ok(r, n.id, f"Node '{n.name}' zone and boundary agree "
                                    f"('{n.trust_zone}')."))
    return out


# ===========================================================================
# CATEGORY 6 - ARCHITECTURE SMELLS & MODEL HYGIENE
# ===========================================================================
@rule("ARCH-no-shared-datastore", "Datastores are not shared between services",
      "architecture", "medium", "microservice shared-database antipattern")
def _shared_datastore(model: SystemModel, r: Rule) -> list[RuleResult]:
    out = []
    for n in model.nodes:
        if n.kind != NodeKind.DATASTORE:
            continue
        # A central logging sink is meant to receive from every service.
        text = f"{n.id} {n.name}".lower()
        if any(h in text for h in ("log", "audit", "siem", "monitor", "telemetry")):
            continue
        writers = {f.source for f in model.flows
                   if f.target == n.id and _is_process(model, f.source)}
        if len(writers) > 1:
            out.append(_bad(r, n.id, f"Datastore '{n.name}' is accessed by "
                                     f"{len(writers)} different services "
                                     f"({', '.join(sorted(writers))}). Shared databases "
                                     f"couple services together and mean one compromised "
                                     f"service exposes everyone's data."))
        else:
            out.append(_ok(r, n.id, f"Datastore '{n.name}' is owned by at most one "
                                    f"service."))
    return out


@rule("MODEL-no-dangling-flow-refs", "Flows point at nodes that exist",
      "hygiene", "high", "modelling validity")
def _dangling_refs(model: SystemModel, r: Rule) -> list[RuleResult]:
    ids = {n.id for n in model.nodes}
    out = []
    for f in model.flows:
        missing = [x for x in (f.source, f.target) if x not in ids]
        if missing:
            out.append(_bad(r, f.id, f"Flow {f.id} points at node(s) that don't exist: "
                                     f"{', '.join(missing)}."))
        else:
            out.append(_ok(r, f.id, f"Flow {f.id} references existing nodes."))
    return out


@rule("MODEL-no-orphan-nodes", "Every node is connected to something",
      "hygiene", "low", "modelling completeness")
def _orphans(model: SystemModel, r: Rule) -> list[RuleResult]:
    connected = {f.source for f in model.flows} | {f.target for f in model.flows}
    out = []
    for n in model.nodes:
        if n.id in connected:
            out.append(_ok(r, n.id, f"Node '{n.name}' is connected."))
        else:
            out.append(_bad(r, n.id, f"Node '{n.name}' has no flows in or out. Either the "
                                     f"diagram is incomplete, or this component is unused "
                                     f"and should be removed."))
    return out


def run_all(model: SystemModel) -> list[RuleResult]:
    """Run every registered rule and return every result (passes included)."""
    results: list[RuleResult] = []
    for r in REGISTRY:
        results.extend(r.fn(model, r))
    return results


def rule_by_id(rule_id: str) -> Optional[Rule]:
    """Look up a Rule from a RuleResult's rule_id (handles the ':subject' suffix)."""
    base = rule_id.split(":")[0]
    return next((r for r in REGISTRY if r.id == base), None)
