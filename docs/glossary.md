# Glossary

Plain-language definitions, referenced by all five onboarding docs.
Each onboarding doc points you at the subset most relevant to that
role — but this file has everything in one place.

**TD (Technical Diagram)**
The customer's own diagram of their system — usually a data-flow
diagram showing services, databases, and the connections between them.
This is the raw input to the whole pipeline.

**TM (Threat Model)**
The output of the threat-generation stage: a structured list of
specific things that could go wrong with a given architecture, usually
organized by STRIDE category.

**DFD (Data-Flow Diagram)**
A diagram showing how data moves between components (processes,
datastores, external actors). Our TDs are a specific kind of DFD.

**STRIDE**
A threat-categorization framework: **S**poofing, **T**ampering,
**R**epudiation, **I**nformation disclosure, **D**enial of service,
**E**levation of privilege. Each generated threat gets tagged with one
of these categories.

**CWE (Common Weakness Enumeration)**
A standardized catalogue of software weakness *types* (e.g. "CWE-311:
Missing Encryption of Sensitive Data"). Threats get tagged with a CWE
where one applies; the SAST scan is filtered using these CWEs.

**CAPEC (Common Attack Pattern Enumeration and Classification)**
A catalogue of known *attack patterns* — how an attacker actually
exploits a given weakness, as opposed to CWE's description of the
weakness itself.

**ATT&CK**
MITRE's framework cataloguing real-world adversary tactics and
techniques, used here mainly as enrichment context for threats.

**Trust boundary**
A line drawn around a group of nodes that share the same level of
trust (e.g. "internet", "dmz", "internal"). Data crossing a trust
boundary is where most threats concentrate.

**Baseline**
The last *approved* version of a project's `SystemModel` — the
reference point that new diagrams or code-derived models are compared
against to detect drift.

**Drift**
A meaningful difference between the current baseline and a freshly
extracted "as-built" model (from a new upload, or from re-scanning the
repo). Drift is what automatically re-triggers the whole assessment
pipeline.

**SystemModel / IR (Intermediate Representation)**
The one shared JSON shape (`schemas/system_model.py`) that every stage
of the pipeline reads and writes — nodes, flows, trust boundaries, and
metadata. "IR" is a general term for this kind of shared internal
format; here it specifically means the `SystemModel` class.

**SAST (Static Application Security Testing)**
Analyzing source code for security weaknesses without running it. In
this project, SAST is done by Checkmarx One, guided by the threat
model's CWEs rather than run as a blind, unguided scan.

**TM-BOM**
A CycloneDX-based export format for threat models, used here as the
target interchange format so our generated threat models can be
consumed by other tooling.
