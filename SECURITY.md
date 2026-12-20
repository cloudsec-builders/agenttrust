# Security policy

## Report a vulnerability

**Do not open a public issue.** Report privately, in one of two ways:

1. **GitHub (preferred):** [open a private report](https://github.com/cloudsec-builders/agenttrust/security/advisories/new)
   (or **Security** tab → **Report a vulnerability**). Only the maintainers see it. You need to be
   signed in to GitHub.
2. **Email:** contact@cloudsecbuilders.com with the subject `Security report`, if you cannot use GitHub.

Please include:

- the AgentTrust version (`agenttrust --version`) and how you run it;
- the configuration or mandate involved;
- a minimal reproduction using **synthetic data only**: never send real credentials, tokens or keys;
- what you expected and what happened.

What happens next:

- We acknowledge your report within **5 business days**.
- We confirm the issue, then keep you informed in the same private report or email thread.
- Fixes that do not risk regressions are released as soon as they are verified. We publish an
  advisory once a fix is available, and credit you if you wish.

Highest priority: a tool call forwarded without an allow decision (proxy boundary bypass), signature
verification issues, and fail-open behavior. Limitations listed under
[What it does not enforce](#what-it-does-not-enforce) are known and documented; a report showing one of
them is worse than described is still welcome.

## Status

AgentTrust 0.3.x is **alpha** software. It addresses part of an independent (Codex) security audit
(findings AT-01 to AT-10; status per finding in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)), but
has not had a full independent security review. Do not make it the only control protecting
production cloud or source-control privileges.

## What AgentTrust enforces

For MCP tool calls that pass through `agenttrust serve`:

- A call is forwarded only if a valid, signed, unexpired and unrevoked mandate for the configured
  agent and server explicitly allows that tool with those argument values.
- Only allowlisted protocol fields are forwarded. Multi-round-trip continuations, task
  augmentation and server-initiated interactions are refused.
- Revocation and expiry are re-checked immediately before forwarding.
- Every error results in a denial.

## What it does not enforce

- **Anything outside its MCP enforcement boundary:** shell commands, other MCP servers, direct
  network or API access, credentials the agent can read (AT-01).
- Protection against processes running as the same OS user, which can read or rewrite the
  AgentTrust home directory, including keys, credentials and revocation state (AT-02).
- Cancellation of operations already forwarded when a mandate is revoked (AT-04).
- Authenticated agent identity and issuer scopes (AT-06), pinning of downstream servers and tool
  definitions (AT-07), protection against prompt injection in tool descriptions and results
  (AT-08), idempotency and replay protection beyond per-call evaluation (AT-09). See
  [docs/BROKER_ARCHITECTURE.md](docs/BROKER_ARCHITECTURE.md) for the 0.3.0 design.
- Tamper-proof audit evidence. The decision log is hash-chained but can be rewritten by its owner.

## Supported versions

| Version | Supported |
|---|---|
| 0.3.x (main) | yes |
| 0.2.1 | no (upgrade to 0.3.1) |
| 0.2.0 | no (upgrade to 0.2.1: fixes AT-03, AT-04, AT-05, AT-10) |
| 0.1.x | no (upgrade; the version 1 checker remains available in 0.2) |

## Independent review

No independent human review has been done yet. `docs/SECURITY_REVIEW_BRIEF.md` describes scope,
claims to break and how to run everything, for whoever performs one.
