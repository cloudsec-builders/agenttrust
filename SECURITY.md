# Security policy

## Status

AgentTrust 0.3.0 (unreleased) is **alpha** software. It addresses part of an independent (Codex) security audit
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
| 0.2.1 | until 0.3.0 is released |
| 0.2.0 | no (upgrade to 0.2.1: fixes AT-03, AT-04, AT-05, AT-10) |
| 0.1.x | no (upgrade; the version 1 checker remains available in 0.2) |

## Independent review

No independent human review has been done yet. `docs/SECURITY_REVIEW_BRIEF.md` describes scope,
claims to break and how to run everything, for whoever performs one.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting
(**Security → Report a vulnerability** on https://github.com/cloudsec-builders/agenttrust).
Please include the version, configuration, and a minimal reproduction using synthetic data. Do not
open public issues for vulnerabilities, and never include real credentials.

We aim to acknowledge reports within 5 business days. Fixes that do not risk regressions are
released as soon as they are verified.

Bypasses of the proxy boundary (a tool call forwarded without an allow decision), signature
verification issues and fail-open behaviors are the highest priority.
