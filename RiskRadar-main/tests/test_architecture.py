"""
Person 2's tests for the architecture stage.

Run any time, without waiting for Person 1's parser:
    pytest tests/test_architecture.py -v
"""
import json
from pathlib import Path

import pytest

from architecture import ai_reviewer, rules
from architecture.score import propose_upgrade, score_model, summarize
from schemas.system_model import SystemModel

SAMPLE_PATH = Path(__file__).parent.parent / "data" / "sample_system_model.json"


@pytest.fixture
def model() -> SystemModel:
    return SystemModel.model_validate(json.loads(SAMPLE_PATH.read_text()))


# --- the catalog ----------------------------------------------------------
def test_catalog_is_populated():
    assert len(rules.REGISTRY) >= 15


def test_every_rule_declares_its_source():
    for r in rules.REGISTRY:
        assert r.reference, f"rule {r.id} has no reference/citation"
        assert r.severity in {"low", "medium", "high", "critical"}


def test_rule_ids_are_unique():
    ids = [r.id for r in rules.REGISTRY]
    assert len(ids) == len(set(ids))


# --- score_model ----------------------------------------------------------
def test_score_model_does_not_raise(model):
    assert len(score_model(model)) > 0


def test_score_model_reports_passes_as_well_as_failures(model):
    results = score_model(model)
    assert any(r.passed for r in results)
    assert any(not r.passed for r in results)


def test_score_model_flags_the_two_broken_flows(model):
    failing = {r.rule_id.split(":")[-1] for r in score_model(model) if not r.passed}
    assert "f2" in failing   # unencrypted internal flow
    assert "f3" in failing   # unencrypted PII flow


def test_public_flow_is_not_a_false_positive(model):
    """f1 carries only public data, so being unauthenticated is a valid
    design choice - it must not be reported as an auth failure."""
    failing = [r for r in score_model(model)
               if not r.passed and r.rule_id.endswith(":f1")]
    auth_failures = [r for r in failing if "authenticat" in r.rule_id.lower()
                     or "crossing" in r.rule_id.lower()]
    assert not auth_failures, f"false positive on public flow f1: {auth_failures}"


def test_pii_flow_is_critical(model):
    pii = [r for r in score_model(model)
           if not r.passed and r.rule_id.startswith("ASVS-sensitive-data")]
    assert pii and all(r.severity == "critical" for r in pii)


def test_summarize_counts_add_up(model):
    results = score_model(model)
    s = summarize(results)
    assert s["passed"] + s["failed"] == s["total_checks"] == len(results)


def test_ai_review_off_by_default_produces_only_deterministic(model):
    assert all(r.origin == "deterministic" for r in score_model(model))


# --- propose_upgrade ------------------------------------------------------
def test_propose_upgrade_does_not_mutate_input(model):
    failed = [r for r in score_model(model) if not r.passed]
    propose_upgrade(model, failed)
    assert next(f for f in model.flows if f.id == "f2").encrypted is False


def test_propose_upgrade_bumps_version(model):
    failed = [r for r in score_model(model) if not r.passed]
    assert propose_upgrade(model, failed).metadata.version == model.metadata.version + 1


def test_propose_upgrade_fixes_the_auto_fixable_failures(model):
    failed = [r for r in score_model(model) if not r.passed]
    assert failed, "fixture should start with failures"
    upgraded = propose_upgrade(model, failed)
    still = [r for r in score_model(upgraded) if not r.passed]
    # Restructuring can create new components, which can raise new findings
    # on a second pass - that is honest, not a failure. We only require that
    # nothing from the ORIGINAL model is left auto-fixable.
    original_flow_ids = {f.id for f in model.flows}
    auto_fixable = [r for r in still
                    if r.rule_id.split(":")[-1] in original_flow_ids
                    and (rules.rule_by_id(r.rule_id) or rules.Rule(
                        "", "", "", "", "", lambda m, r: [], "none")).auto_fix != "none"]
    assert not auto_fixable, f"these should have been fixed: {[r.rule_id for r in auto_fixable]}"


def test_propose_upgrade_upgrades_weak_protocols(model):
    failed = [r for r in score_model(model) if not r.passed]
    upgraded = propose_upgrade(model, failed)
    protocols = {f.id: f.protocol for f in upgraded.flows}
    assert protocols["f2"] == "HTTPS"   # was HTTP
    assert protocols["f3"] == "mTLS"    # was TCP


def test_propose_upgrade_keeps_flow_references_valid(model):
    failed = [r for r in score_model(model) if not r.passed]
    upgraded = propose_upgrade(model, failed)
    node_ids = {n.id for n in upgraded.nodes}
    for flow in upgraded.flows:
        assert flow.source in node_ids and flow.target in node_ids


def test_propose_upgrade_never_moves_existing_nodes(model):
    """Structural upgrades ADD components; they must never silently
    relocate an existing one into a different trust zone."""
    failed = [r for r in score_model(model) if not r.passed]
    upgraded = propose_upgrade(model, failed)
    before = {n.id: n.trust_zone for n in model.nodes}
    for n in upgraded.nodes:
        if n.id in before:
            assert n.trust_zone == before[n.id]


# --- the AI layer's guardrails (no Ollama needed to test these) -----------
def test_ai_reviewer_strips_think_blocks_and_fences():
    reply = '<think>reasoning</think>\n```json\n[{"title":"t","reason":"r",' \
            '"evidence_ids":["x"],"severity":"low"}]\n```'
    assert len(ai_reviewer._extract_json_array(reply)) == 1


def test_ai_reviewer_returns_empty_on_unparseable_reply():
    assert ai_reviewer._extract_json_array("I'm sorry, I can't do that.") == []


def test_ai_reviewer_drops_hallucinated_node_ids(model):
    raw = [
        {"title": "Real", "reason": "cites a real node.",
         "evidence_ids": ["gateway"], "severity": "high"},
        {"title": "Fake", "reason": "cites a node that does not exist.",
         "evidence_ids": ["redis_cache_that_is_not_here"], "severity": "critical"},
    ]
    kept = ai_reviewer._validate_findings(model, raw)
    assert len(kept) == 1
    assert "gateway" in kept[0].rule_id


def test_ai_findings_are_tagged_and_never_pass(model):
    raw = [{"title": "T", "reason": "R", "evidence_ids": ["gateway"], "severity": "high"}]
    for f in ai_reviewer._validate_findings(model, raw):
        assert f.origin == "ai-suggested"
        assert f.passed is False


def test_ai_suggestions_are_never_auto_fixed(model):
    """An AI suggestion must never cause propose_upgrade to change the model."""
    ai = ai_reviewer._validate_findings(
        model, [{"title": "T", "reason": "R", "evidence_ids": ["f2"], "severity": "high"}])
    upgraded = propose_upgrade(model, ai)
    assert next(f for f in upgraded.flows if f.id == "f2").encrypted is False


# --- rendering & true diff ------------------------------------------------
def test_to_dot_produces_valid_looking_graph(model):
    from architecture.render import to_dot
    dot = to_dot(model)
    assert dot.startswith("digraph")
    assert dot.rstrip().endswith("}")
    for n in model.nodes:
        assert f'"{n.id}"' in dot


def test_to_dot_escapes_quotes():
    from architecture.render import _esc
    assert _esc('a "b" c') == 'a \\"b\\" c'


def test_diff_reports_only_real_changes(model):
    from architecture.render import diff_models
    assert diff_models(model, model) == []


def test_diff_catches_the_upgrade(model):
    from architecture.render import changed_flow_ids, diff_models
    failed = [r for r in score_model(model) if not r.passed]
    upgraded = propose_upgrade(model, failed)
    changes = diff_models(model, upgraded)
    fields = {(c.entity_id, c.field) for c in changes}
    assert ("f2", "encrypted") in fields
    assert ("f3", "encrypted") in fields
    # Design rules may also restructure, so the changed set is a superset.
    assert {"f2", "f3"}.issubset(changed_flow_ids(model, upgraded))


def test_selective_accept_only_changes_accepted_flows(model):
    """The core guarantee behind the accept/reject UI."""
    from architecture.render import changed_flow_ids
    failed = [r for r in score_model(model) if not r.passed]
    only_f2 = [r for r in failed if r.rule_id.endswith(":f2")]
    upgraded = propose_upgrade(model, only_f2)
    assert changed_flow_ids(model, upgraded) == {"f2"}
    assert next(f for f in upgraded.flows if f.id == "f3").encrypted is False


# --- zone resolution: we must NOT require a fixed vocabulary ---------------
import pytest as _pytest


@_pytest.mark.parametrize("zone,expected", [
    ("internal", 2), ("Internal Network", 2), ("INTERNAL-VPC", 2),
    ("prod_internal", 2), ("Prod VPC", 2), ("Corporate Network", 2),
    ("DMZ", 1), ("dmz / perimeter", 1), ("Public Subnet", 1),
    ("Internet", 0), ("Third Party", 0),
    ("PCI CDE", 3), ("Restricted Data", 3),
])
def test_zone_names_are_matched_flexibly(zone, expected):
    from architecture.rules import _level_by_name
    assert _level_by_name(zone) == expected


def _weird_zone_model() -> SystemModel:
    """Zones named so vaguely that no keyword can help."""
    return SystemModel.model_validate({
        "metadata": {"title": "Weird", "version": 1, "source": "manual-upload"},
        "nodes": [
            {"id": "browser", "name": "Browser", "kind": "external", "trust_zone": "Zone A"},
            {"id": "edge", "name": "Edge", "kind": "process", "trust_zone": "Zone B"},
            {"id": "core", "name": "Core", "kind": "process", "trust_zone": "Zone C"},
            {"id": "db", "name": "DB", "kind": "datastore", "trust_zone": "Zone C"},
        ],
        "flows": [
            {"id": "x1", "source": "browser", "target": "edge", "protocol": "HTTPS",
             "encrypted": True, "authenticated": False, "data_classification": "public"},
            {"id": "x2", "source": "edge", "target": "core", "protocol": "HTTP",
             "encrypted": False, "authenticated": True, "data_classification": "internal"},
            {"id": "x3", "source": "core", "target": "db", "protocol": "TCP",
             "encrypted": False, "authenticated": True, "data_classification": "pii"},
        ],
        "trust_boundaries": [],
    })


def test_unrecognised_zones_are_inferred_from_topology():
    from architecture.rules import resolve_zones
    levels, how = resolve_zones(_weird_zone_model())
    assert levels["Zone A"] == 0    # holds an external actor
    assert levels["Zone B"] == 1    # reached directly from outside
    assert levels["Zone C"] == 2    # one hop further in
    assert all(v == "inferred" for v in how.values())


def test_inference_is_reported_never_silent():
    results = score_model(_weird_zone_model())
    reported = [r for r in results
                if r.rule_id.startswith("ZONE-vocabulary") and not r.passed]
    assert len(reported) == 3
    assert all("isn't a name we recognise" in r.reason for r in reported)


def test_scoring_still_works_with_unrecognised_zone_names():
    """The real point: weird zone names must not silently disable rules."""
    results = score_model(_weird_zone_model())
    failing = [r for r in results if not r.passed]
    assert any(r.rule_id.startswith("ASVS-sensitive-data") for r in failing)
    assert any(r.rule_id.startswith("R8-internal-traffic-encrypted") for r in failing)


def test_known_zone_names_are_not_marked_inferred(model):
    from architecture.rules import resolve_zones
    _, how = resolve_zones(model)
    assert all(v == "name" for v in how.values())


# --- design rules: structural upgrades ------------------------------------
LEGACY_PATH = Path(__file__).parent.parent / "data" / "sample_legacy_design.json"


def _legacy() -> SystemModel:
    return SystemModel.model_validate(json.loads(LEGACY_PATH.read_text()))


def test_legacy_fixture_is_valid():
    m = _legacy()
    node_ids = {n.id for n in m.nodes}
    for f in m.flows:
        assert f.source in node_ids and f.target in node_ids


def test_design_rules_fire_on_a_bad_design():
    failing = {r.rule_id.split(":")[0] for r in score_model(_legacy()) if not r.passed}
    assert "DESIGN-api-gateway" in failing
    assert "DESIGN-service-layer-before-datastore" in failing
    assert "DESIGN-datastore-ownership" in failing


def test_design_rules_do_not_over_fire_on_a_reasonable_design(model):
    """The shared fixture already has a gateway and one entry point, so the
    gateway and service-layer rules must NOT fire on it."""
    failing = {r.rule_id.split(":")[0] for r in score_model(model) if not r.passed}
    assert "DESIGN-api-gateway" not in failing
    assert "DESIGN-service-layer-before-datastore" not in failing


def test_upgrade_actually_adds_components():
    """The headline behaviour: the upgraded diagram is structurally
    different, not just recoloured."""
    m = _legacy()
    upgraded = propose_upgrade(m, [r for r in score_model(m) if not r.passed])
    assert len(upgraded.nodes) > len(m.nodes)
    assert len(upgraded.flows) > len(m.flows)
    new_names = {n.name for n in upgraded.nodes} - {n.name for n in m.nodes}
    assert any("gateway" in n.lower() for n in new_names)


def test_upgrade_routes_external_traffic_through_the_gateway():
    m = _legacy()
    upgraded = propose_upgrade(m, [r for r in score_model(m) if not r.passed])
    externals = {n.id for n in upgraded.nodes if n.kind.value == "external"}
    entry_points = {f.target for f in upgraded.flows if f.source in externals}
    assert len(entry_points) == 1, f"expected one front door, got {entry_points}"


def test_upgrade_removes_direct_external_datastore_access():
    m = _legacy()
    upgraded = propose_upgrade(m, [r for r in score_model(m) if not r.passed])
    externals = {n.id for n in upgraded.nodes if n.kind.value == "external"}
    stores = {n.id for n in upgraded.nodes if n.kind.value == "datastore"}
    for f in upgraded.flows:
        assert not (f.source in externals and f.target in stores)


def test_every_leg_of_a_split_flow_gets_the_security_fix():
    """Inserting a middleware must not leave inner hops unencrypted."""
    m = _legacy()
    upgraded = propose_upgrade(m, [r for r in score_model(m) if not r.passed])
    for f in upgraded.flows:
        assert f.encrypted is not False, f"leg {f.id} left unencrypted"


def test_upgrade_keeps_the_model_valid():
    m = _legacy()
    upgraded = propose_upgrade(m, [r for r in score_model(m) if not r.passed])
    node_ids = {n.id for n in upgraded.nodes}
    flow_ids = [f.id for f in upgraded.flows]
    assert len(flow_ids) == len(set(flow_ids)), "duplicate flow ids"
    for f in upgraded.flows:
        assert f.source in node_ids and f.target in node_ids


def test_upgrade_reduces_failures():
    m = _legacy()
    before = [r for r in score_model(m) if not r.passed]
    upgraded = propose_upgrade(m, before)
    after = [r for r in score_model(upgraded) if not r.passed]
    assert len(after) < len(before)


def test_datastore_owner_chosen_by_name_affinity():
    """orders_db should be owned by orders_svc, not whoever sorts first."""
    m = _legacy()
    upgraded = propose_upgrade(m, [r for r in score_model(m) if not r.passed])
    writers = {f.source for f in upgraded.flows if f.target == "orders_db"}
    assert "billing_svc" not in writers
    assert "reporting_svc" not in writers


def test_logging_sink_is_not_flagged_as_shared_database():
    """Central logging is meant to be written to by every service."""
    m = _legacy()
    upgraded = propose_upgrade(m, [r for r in score_model(m) if not r.passed])
    failing = [r for r in score_model(upgraded) if not r.passed]
    assert not any("central_logging" in r.rule_id for r in failing)


def test_selective_design_accept_applies_only_what_was_chosen():
    """Accepting only the gateway must not also add central logging."""
    m = _legacy()
    failed = [r for r in score_model(m) if not r.passed]
    only_gateway = [r for r in failed if r.rule_id.startswith("DESIGN-api-gateway")]
    upgraded = propose_upgrade(m, only_gateway)
    names = {n.name.lower() for n in upgraded.nodes}
    assert any("gateway" in n for n in names)
    assert not any("logging" in n for n in names)


def test_propose_upgrade_still_does_not_mutate_input():
    m = _legacy()
    before_nodes = len(m.nodes)
    propose_upgrade(m, [r for r in score_model(m) if not r.passed])
    assert len(m.nodes) == before_nodes
