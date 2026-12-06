---
name: agenttrust-security-review
description: Security review of an AgentTrust change against its invariants and threat model. Run it yourself, without being asked, before committing or opening a PR that touches src/agenttrust/ (policy, service, mcp/, broker, revocation, signing, mandate, credentials, issuers, audit, config, paths, fsutil), docs/THREAT_MODEL.md, or CI workflows. Also on "security review", "revue de sécurité", /agenttrust-security-review.
---

# AgentTrust security review

Goal: no change weakens a denial. Review the diff (`git diff origin/main...HEAD` plus uncommitted changes) and the code it calls.

## 1. Invariants (CLAUDE.md) — check each one the diff can reach

1. Fail closed: every new exception path, unreadable state or unwritable log ends in deny. Look for bare `except`, `return None`/`True` on error, default-allow branches.
2. Identity and server binding only from the `serve` command line or the kernel peer uid + `broker.toml`; never from MCP messages, `clientInfo`, `_meta`.
3. Forwarded message = the evaluated object, rebuilt from allowlisted fields. A new MCP field or method is refused unless explicitly supported and tested.
4. Every `tools/call`: authorize -> confirm_forward -> outcome, with a durable `forward` record before forwarding.
5. Allow matching strict (exact values, normalized paths, no traversal or symlink escape); deny matching loose.
6. No LLM, network or telemetry in the decision path; no new runtime dependency; crypto only via `cryptography`.
7. No raw tool arguments, results or credentials in logs or agent-facing messages (fixed templates only).
8. Revocation only replaced by a complete validated document, atomically, with a higher `sequence`; nothing removes a revocation.
9. Broker never holds an issuer private key; mandates bound to its instance id and a scoped issuer.
10. No real credentials or cloud resources in tests or examples.
11. `legacy.py` unchanged; no setuid or capabilities reintroduced in the tools host.

## 2. Classic checks on the diff

Path handling (TOCTOU, symlinks, `..`, case), file permissions on created state (0600/0700), atomic writes, time handling (expiry, clock skew, timezone), signature verification before any use of mandate content, subprocess arguments (no shell), secrets in the diff.

## 3. Tests and docs

- New rule or relaxed check -> negative tests in `tests/test_policy.py` / `tests/test_proxy.py`.
- Guarantee or limitation changed -> `docs/THREAT_MODEL.md` and `tests/test_bypass_limitations.py` updated together.
- Run `pytest -q` and `ruff check src tests`; report the result.

## Output

Findings ranked most severe first: file:line, the invariant broken, a concrete attack scenario, the fix. Then "No finding" for each invariant checked if clean. Fix blocking findings before committing; never commit with an open invariant break.
