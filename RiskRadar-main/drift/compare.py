"""
Owned by: Person 4 (Drift & code scan)

Also owns the re-trigger logic described in the project brief: when
diff_models() finds meaningful drift, that's what causes pipeline.py
to re-run scoring, threat generation, and the scan.
"""
from dataclasses import dataclass

from schemas.system_model import SystemModel
from threats.generate import Threat


@dataclass
class DriftResult:
    # changed=True is the signal pipeline.py's check_for_drift() uses to
    # decide whether to re-run the whole assessment. Everything else here
    # is just the detail behind that one boolean, for logging/UI display.
    changed: bool
    added_nodes: list[str]
    removed_nodes: list[str]
    added_flows: list[str]
    removed_flows: list[str]


@dataclass
class Finding:
    # One row of Checkmarx scan output, already filtered/mapped down to the
    # threat it corresponds to. This is what the "Code findings" UI tab
    # renders, and what run_checkmarx_scan() below returns.
    id: str
    threat_id: str      # links back to a Threat.id from threats/generate.py
    file_path: str
    line: int
    description: str


def diff_models(baseline: SystemModel, current: SystemModel) -> DriftResult:
    """Graph diff between the approved baseline and a freshly extracted model.

    This is an ID-based diff: two nodes/flows are considered "the same" if
    they share an `id`, regardless of any other field. That means renaming
    a node's `name` or flipping a flow's `encrypted` flag WITHOUT changing
    its `id` will NOT show up here as drift — only additions/removals of
    node/flow ids will. If the team decides attribute-level changes (e.g.
    an existing flow losing encryption) should also count as "meaningful
    drift", that needs a schema change to DriftResult to carry a
    `modified_flows` field — propose that in the team channel first,
    per the schema-change process, rather than silently extending this.
    """
    # Pull just the ids out of each model into plain sets — this is what
    # lets us use Python's built-in set arithmetic (below) instead of
    # writing our own comparison loops.
    baseline_node_ids = {n.id for n in baseline.nodes}
    current_node_ids = {n.id for n in current.nodes}
    baseline_flow_ids = {f.id for f in baseline.flows}
    current_flow_ids = {f.id for f in current.flows}

    # Set difference (A - B) = "things in A that aren't in B".
    # current - baseline  -> ids that are new in the current model  -> "added"
    # baseline - current  -> ids that existed before but don't now  -> "removed"
    # sorted() just keeps the output deterministic (nice for tests/diffing).
    added_nodes = sorted(current_node_ids - baseline_node_ids)
    removed_nodes = sorted(baseline_node_ids - current_node_ids)
    added_flows = sorted(current_flow_ids - baseline_flow_ids)
    removed_flows = sorted(baseline_flow_ids - current_flow_ids)

    # Any of the four lists having something in it means the architecture
    # moved since the last approved baseline -> that's "drift".
    changed = bool(added_nodes or removed_nodes or added_flows or removed_flows)

    return DriftResult(
        changed=changed,
        added_nodes=added_nodes,
        removed_nodes=removed_nodes,
        added_flows=added_flows,
        removed_flows=removed_flows,
    )


def _fallback_findings(threats: list[Threat]) -> list[Finding]:
    """Graceful-degradation path: used if the real Checkmarx call fails or
    isn't configured yet. Returns one placeholder Finding per threat that
    has a CWE, so the pipeline and UI have something real to render even
    when the live scan isn't available. NEVER silently hide that this is
    placeholder data — callers should know findings came from here.
    """
    # One Finding per threat that actually has a CWE (threats without a CWE
    # — e.g. repudiation threats that depend on logging we don't model —
    # have nothing for Checkmarx to match against, so we skip those here).
    return [
        Finding(
            id=f"placeholder-{t.id}",
            threat_id=t.id,
            file_path="(no live scan available)",   # deliberately not a real path -
            line=0,                                  # makes it obvious in the UI that
            description=f"Placeholder finding for {t.title} (CWE {t.cwe}) — "  # this isn't a
                        f"live Checkmarx scan did not run.",                    # real scan result
        )
        for t in threats
        if t.cwe
    ]


def run_checkmarx_scan(repo_path: str, threats: list[Threat]) -> list[Finding]:
    """Trigger a Checkmarx One scan via the cx CLI, filtered to the CWEs in `threats`.

    Assumes `cx configure` has already been run once locally with a valid
    API key (see README/.env.example) — this function does not handle auth
    itself. If the CLI isn't installed, isn't configured, or the scan
    fails/times out for any reason, this falls back to a clearly-labeled
    placeholder Finding list rather than crashing the pipeline.

    NOTE: the exact flags for retrieving machine-readable results (as
    opposed to just triggering the scan) vary by installed CLI version —
    run `cx scan create --help` and `cx results --help` locally to confirm
    the output/export flags match what's assumed below before relying on
    this in the actual demo.
    """
    import json
    import subprocess
    import uuid

    # A fresh, unique project name per call so repeated demo runs don't
    # collide with an existing Checkmarx project of the same name.
    project_name = f"td-tm-platform-{uuid.uuid4().hex[:8]}"

    # Using a fixed, sensible preset ("OWASP Top 10 - 2021") rather than the
    # full default query set — this is what makes the scan "guided" rather
    # than a blind full scan. A more advanced version would dynamically pick
    # (or build) a preset based on the specific CWEs in `threats`, using
    # Checkmarx's preset/query reference data — see the team channel for the
    # PDF reference — but that's a stretch goal, not required for the demo.
    PRESET_NAME = "OWASP Top 10 - 2021"

    try:
        # subprocess.run() shells out to the real `cx` CLI exactly as if you
        # typed it yourself. capture_output=True grabs stdout/stderr instead
        # of printing them; check=True makes a non-zero exit code raise
        # CalledProcessError, which we catch below.
        result = subprocess.run(
            [
                "cx", "scan", "create",
                "--project-name", project_name,
                "--branch", "main",
                "-s", repo_path,           # what to scan: a local path or repo URL
                "--scan-types", "sast",
                "--sast-preset-name", PRESET_NAME,
                "--output-format", "json",  # machine-readable output, not the human CLI text
            ],
            capture_output=True,
            text=True,
            timeout=600,  # scans can genuinely take minutes - don't hang forever
            check=True,
        )
        scan_output = json.loads(result.stdout)
    except (subprocess.SubprocessError, FileNotFoundError, json.JSONDecodeError, OSError) as e:
        # Covers: cx not installed (FileNotFoundError), cx not configured or
        # the scan itself failing (SubprocessError/CalledProcessError), the
        # scan timing out (also SubprocessError), or malformed JSON back
        # (JSONDecodeError). Any of these -> fall back, don't crash the demo.
        print(f"[run_checkmarx_scan] Real scan unavailable ({e}); using fallback findings.")
        return _fallback_findings(threats)

    # Person 3's threats/generate.py guarantees every Threat.cwe is either
    # None or the full "CWE-311" form (see _finalise() in that file) - so a
    # plain string comparison against Checkmarx's own CWE field is safe here,
    # no format normalizing needed on our side.
    threat_cwes = {t.cwe for t in threats if t.cwe}
    findings: list[Finding] = []

    # NOTE: the exact shape of `scan_output` depends on your CLI version's
    # JSON schema — adjust the field names below (results/vulnerabilities/
    # cweId/fileName/line) to match what `cx scan create --output-format
    # json` actually returns once you've run it once and inspected it.
    for raw in scan_output.get("results", []):
        cwe = raw.get("cweId") or raw.get("cwe")
        if cwe and cwe in threat_cwes:
            # This is the actual "guided" filtering step: only keep scan
            # results whose CWE was something our threat model predicted -
            # everything else Checkmarx found gets silently dropped here.
            matching_threat = next(t for t in threats if t.cwe == cwe)
            findings.append(Finding(
                id=raw.get("id", str(uuid.uuid4())),
                threat_id=matching_threat.id,
                file_path=raw.get("fileName", "unknown"),
                line=raw.get("line", 0),
                description=raw.get("description", f"Finding matching CWE {cwe}"),
            ))

    # If the real scan ran but nothing matched our predicted CWEs, fall back
    # too - an empty findings list would look identical to "scan succeeded
    # and everything's fine", which is misleading if the real cause is that
    # nothing in scan_output matched the shape we expected above.
    return findings if findings else _fallback_findings(threats)