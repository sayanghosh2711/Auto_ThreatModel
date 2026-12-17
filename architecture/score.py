"""
Owned by: Person 2 (Architecture)

This is the public entry point for the architecture stage. pipeline.py
and everyone else's code calls exactly these two functions:

    score_model(model)                  -> list[RuleResult]
    propose_upgrade(model, failed)      -> SystemModel

Both signatures are unchanged from the walking skeleton.

The actual checks live in architecture/rules.py (a catalog of 19
registered rules) and the optional local-AI second opinion lives in
architecture/ai_reviewer.py. This file just wires those together, so
adding a rule never means touching the engine.

RuleResult is re-exported here so existing imports
(`from architecture.score import RuleResult`) keep working.
"""
from __future__ import annotations

from architecture import rules as _rules
from architecture.rules import (  # re-exported for convenience
    REGISTRY,
    Rule,
    RuleResult,
    WEAK_PROTOCOLS,
)
from schemas.system_model import SystemModel


def score_model(model: SystemModel, use_ai_review: bool = False) -> list[RuleResult]:
    """Check the model against the best-practice rule catalog.

    Returns one RuleResult per check performed - passes AND failures, so
    a reader can tell "checked, fine" apart from "never looked at".

    use_ai_review: if True, additionally asks a LOCAL Ollama model what
    the catalog missed. Those extra results are tagged
    origin="ai-suggested" and are always additions - the AI can never
    flip a deterministic pass into a fail. If Ollama isn't running, this
    silently adds nothing rather than failing. Defaults to False so the
    pipeline stays fast and fully offline-deterministic.
    """
    results = _rules.run_all(model)

    # Design-quality rules run alongside the security rules. These are the
    # ones that propose structural change (add a component, reroute traffic)
    # rather than flipping a field.
    from architecture import design_rules
    design_results, _ = design_rules.evaluate(model)
    results = design_results + results

    if use_ai_review:
        from architecture import ai_reviewer
        results = results + ai_reviewer.review(model, results)

    return results


def summarize(results: list[RuleResult]) -> dict[str, object]:
    """Convenience for the UI tab and the demo printout: counts by
    outcome, by severity, and by origin."""
    failed = [r for r in results if not r.passed]
    by_severity: dict[str, int] = {}
    for r in failed:
        by_severity[r.severity] = by_severity.get(r.severity, 0) + 1
    return {
        "total_checks": len(results),
        "passed": len(results) - len(failed),
        "failed": len(failed),
        "failed_by_severity": by_severity,
        "deterministic_failures": len([r for r in failed if r.origin == "deterministic"]),
        "ai_suggestions": len([r for r in failed if r.origin == "ai-suggested"]),
    }


# ---------------------------------------------------------------------------
# propose_upgrade
# ---------------------------------------------------------------------------
def _secure_protocol_for(current: str | None) -> str:
    if not current:
        return "TLS"
    return _rules.WEAK_PROTOCOLS.get(current.strip().lower(), current)


def propose_upgrade(model: SystemModel, failed_rules: list[RuleResult]) -> SystemModel:
    """Return a NEW SystemModel with the failed rules fixed where a fix
    can be applied honestly and automatically.

    What gets auto-fixed is declared per-rule in rules.py via each rule's
    `auto_fix` field, so this function never needs to know about
    individual rules:

        encrypt      -> encrypted=True (+ protocol upgraded if plaintext)
        authenticate -> authenticated=True
        protocol     -> plaintext protocol swapped for its secure twin
        none         -> left alone, still reported

    Deliberately NOT auto-fixed, because these are design decisions a
    human must make rather than flags to flip:
      - multiple external entry points (needs a topology redesign)
      - external actor reaching a datastore directly (needs a new node)
      - datastore or external actor placed in the wrong zone
      - shared datastore between services (needs service ownership split)
      - missing data classification (nobody can guess what the data is)
      - orphan nodes / dangling references (the diagram is wrong, and
        silently "fixing" it would hide a real modelling error)

    AI-suggested findings are never auto-fixed - only human-reviewable.

    The `model` argument is never modified; this returns a deep copy.
    """
    from architecture import design_rules
    from architecture.transforms import apply_proposals

    upgraded = model.model_copy(deep=True)
    upgraded.metadata.version = model.metadata.version + 1

    # --- 1. Structural changes first -------------------------------------
    # These add components and reroute traffic, so they must happen before
    # field-level fixes: a fix applied to flow f1 should also land on the
    # new leg f1__leg2 that structural change creates.
    accepted_ids = {r.rule_id for r in failed_rules if r.origin == "deterministic"}
    structural = design_rules.proposals_for(upgraded, accepted_ids)
    apply_proposals(upgraded, structural)

    # --- 2. Field-level security fixes -----------------------------------
    flows_by_id = {f.id: f for f in upgraded.flows}

    for result in failed_rules:
        if result.origin != "deterministic":
            continue

        if result.rule_id.split(":")[0].startswith("DESIGN-"):
            continue          # already handled structurally in step 1
        rule = _rules.rule_by_id(result.rule_id)
        if rule is None or rule.auto_fix == "none":
            continue

        subject = result.rule_id.split(":", 1)[1] if ":" in result.rule_id else ""
        # A structural change can split one flow into a CHAIN of legs
        # (f1 -> f1__leg2 -> f1__leg2_2 ...). Every leg on that path must
        # get the fix, or inserting a middleware would silently leave the
        # inner hops unencrypted - which would be worse than not
        # restructuring at all.
        targets = [f for f in upgraded.flows
                   if f.id == subject or f.id.startswith(f"{subject}__leg")]
        if not targets:
            continue  # system-wide finding, or the subject is a node not a flow

        actions = rule.auto_fix.split("+")
        for flow in targets:
            if "encrypt" in actions:
                flow.encrypted = True
                flow.protocol = _secure_protocol_for(flow.protocol)
            if "authenticate" in actions:
                flow.authenticated = True
            if "protocol" in actions:
                flow.protocol = _secure_protocol_for(flow.protocol)

    return upgraded
