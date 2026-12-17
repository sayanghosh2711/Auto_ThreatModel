# Proposal: optional fields on `Flow` and `Node`

**Raised by:** Person 2 (Architecture)
**Status:** proposal — not implemented. Needs the schema-change process
(propose in channel → ack → schema + fixture + `test_schema.py` in one
commit).

## The problem

The architecture stage currently runs 19 rules. That number is capped by
the schema, not by the rule catalogue.

Real rule engines have more rules because their models carry more
fields. Threagile's connection model records VPN usage, IP filtering,
read-only status, a seven-level authentication-strength enum,
authorization level, and cloud-provider tags. Our `Flow` has six fields.

The rules we *can't* write today aren't exotic — they're the rest of
microSecEnD's own list (R3–R6, R9–R14, R16–R18): token validation,
login-attempt limits, central logging, log sanitisation, circuit
breakers, load balancing, service-registry hardening, secrets
management. Every one needs a field we don't have. Writing them anyway
would produce checks that always answer "unknown", which inflates the
rule count without telling anyone anything true.

## What's proposed

Every field below is **optional with a `None` default**, so:

- the existing fixture still validates unchanged,
- `tests/test_schema.py` still passes unchanged,
- nobody else's stage has to change a single line,
- `None` keeps meaning "unknown", never "false".

### On `Flow`

| Field | Type | Unlocks |
|---|---|---|
| `auth_strength` | `Optional[str]` — `none`/`credentials`/`session`/`token`/`client-cert`/`mfa` | microSecEnD **R5** (token validation), **R4** (identity propagation). Distinguishes a shared API key from mTLS — today both are just `authenticated=True`. |
| `vpn` | `Optional[bool]` | Whether an unencrypted link is tunnelled. Today a VPN'd plaintext link and a genuinely exposed one look identical. |
| `ip_filtered` | `Optional[bool]` | Network-level restriction as a compensating control. |
| `readonly` | `Optional[bool]` | Blast radius — a read-only DB link is a very different risk from a writable one. |
| `rate_limited` | `Optional[bool]` | Threagile DoS-risk rules; microSecEnD **R6** (login-attempt limits). |

### On `Node`

| Field | Type | Unlocks |
|---|---|---|
| `technology` | `Optional[str]` — e.g. `api-gateway`, `service-registry`, `message-broker`, `vault`, `load-balancer`, `logging` | The single biggest unlock. Enables **R3**, **R9–R14**, **R16–R18** — you cannot check "a central logging subsystem exists" without knowing which node is the logger. Also removes the guesswork in R1: today we infer "gateway" from topology; this would state it. |
| `internet_facing` | `Optional[bool]` | Exposure, independent of trust-zone naming. |
| `redundant` | `Optional[bool]` | Single-point-of-failure / availability rules. |
| `hardened` | `Optional[bool]` | Threagile "missing hardening" (CIS benchmarks). |

## Cost / benefit

| | Option A (today) | Option B (with these fields) |
|---|---|---|
| Rules | 19 | roughly 32–35 |
| microSecEnD coverage | 4 of 17 | 14–16 of 17 |
| Schema change needed | none | additive, backwards-compatible |
| Risk to other stages | none | low — all fields optional |
| Cost to Person 1 | none | must populate new fields during extraction, or leave `None` |
| Cost to Person 3 | none | none, but `auth_strength` and `technology` would sharpen their STRIDE matching too |

## Honest recommendation for a 2-day deadline

**Ship Option A. Present Option B as the roadmap slide.**

Option A works today, is fully tested, and needs nothing from anyone
else. Option B's value depends entirely on Person 1's extraction
actually *filling in* the new fields — if ingestion leaves them `None`,
the extra rules all return "unknown" and we've spent our remaining time
adding a schema change that produced nothing visible.

There is also a demo argument for A: "we implemented only the rules our
data can honestly answer, and here's exactly what more data would buy
us" is a more credible story to judges than a large rule count where
most checks quietly return "unknown".

If the team does want Option B, the smallest high-value slice is
**`Node.technology` alone** — one field, and on its own it unlocks the
largest group of blocked rules.
