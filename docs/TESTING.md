# Testing

```bash
pip install -e ".[dev,interop]"     # interop = official MCP Python SDK, optional
pytest                              # all suites
ruff check src tests && ruff format --check src tests
agenttrust demo run                 # scripted end-to-end demo
```

## Suites

| File | Covers |
|---|---|
| `tests/test_paths_and_mandate.py` | Path canonicalization, mandate schema validation (24 invalid-mandate cases), strict JSON |
| `tests/test_policy.py` | Allow/deny semantics, constraint operators, type strictness, case handling, validity window, identity/session/server binding |
| `tests/test_signing_revocation_audit.py` | Signature tampering (9 variants), untrusted issuers, revocation store failures, fail-closed authorizer, log chain tamper detection, redaction, re-init after lost revocation state |
| `tests/test_proxy.py` | Real stdio processes: forwarding vs. denial, `tools/list` filtering, capability filtering, refused methods, malformed traffic (duplicate keys, batches, bad ids, notifications), duplicate in-flight ids, sampling blocked, unsolicited server messages, identity claims ignored, live revocation and expiry, downstream crash, minimal downstream environment, startup refusals, SIGTERM and clean shutdown |
| `tests/test_bypass_limitations.py` | Characterization tests that **document** bypasses outside the proxy boundary (same-user access to the home) |
| `tests/test_cli_and_demo.py` | Complete CLI workflow, `doctor`, TOML policies, `demo setup`, example policies, the end-to-end demo |
| `tests/test_sdk_interop.py` | Official MCP SDK client through the proxy to an SDK server (2026-07-28 and handshake era) and to the demo server (fallback to `initialize`); resource bypass attempt |
| `tests/test_mcp_coverage.py` | AT-03: continuation fields, task fields, unknown fields, `_meta` and capability stripping, `input_required`/task results, server-initiated requests, protocol version validation (asserted against what the downstream server received) |
| `tests/test_revocation_timing.py` | AT-04: revocation and expiry at each stage of a call, with deterministic hooks (in-process proxy) and a gate-controlled downstream tool |
| `tests/test_revocation_recovery.py` | AT-05: atomic recovery, interrupted recovery, concurrent authorization during recovery, in-memory mandates with deleted files, multi-process revocations, state format validation |
| `tests/test_audit_model.py` | AT-10: authorization/forward/outcome records, outcome classes, no arguments or results in the log, minimized agent-facing messages |
| `tests/test_legacy_v1.py` | Version 1 behavior and CLI exit codes, unchanged from 0.1.0 |
| `tests/test_broker.py` | Broker over a Unix socket: kernel-reported peer credentials, identity selection, refused or spoofed hellos, mandate submission and append-only revocation, tools host (allowed uid only, pins, session tokens) |
| `tests/test_credentials.py` | Short-lived downstream credentials per session (GitHub App, AWS STS): mandate scope can only narrow, duration cap, revocation at session end, no JWT leak, mint failure refuses to start |
| `tests/test_dogfood.py` | Our own coding agent behind AgentTrust with a fake GitHub (offline): the five allowed operations, out-of-mandate actions never reach GitHub, the log has no token, the reviewer agent is limited to its pull request |
| `tests/test_install.py` | `broker install`: generated systemd and launchd units (real executable, hardening, unprivileged service users), refusal of executables under a home directory and of non-root runs |
| `tests/test_issuers.py` | Issuer scopes, scope expiry, audience binding, invalid scopes rejected before writing, key-less broker homes |
| `tests/test_key_leak_check.py` | `tools/agent-run/key_leak_check.py`: removes an LLM key an agent wrote to GitHub, fails on a leak, fails closed on API errors |
| `tests/test_llm_key_proxy.py` | `tools/agent-run/llm_key_proxy.py`: injects the key and drops client credentials, refuses other paths, chunked or oversized requests, and startup without a key or with a plain-HTTP upstream |
| `tests/test_weekly_report.py` | `tools/agent-run/weekly_report.py`: totals across runs (including runs without a report), untrusted report content validated, non-HTTPS redirects refused, API errors fail the report |
| `tests/test_policy_tools.py` | Policy authoring: draft from a tools snapshot, observation mode (unplanned calls logged, hard denials kept, expiry), suggested rules from observed calls |
| `tests/test_tool_pinning.py` | Tool-definition pinning (rug-pull protection): changed definitions hidden and denied, call before listing denied, `list_changed` needs relisting, malformed digests rejected, CLI snapshot and pin |

`tests/servers/recorder_server.py` is a stdlib MCP server that records every message it receives.
The proxy tests use it to assert what did *not* reach the downstream server.

## Current results (0.3.1)

Run locally on macOS 15.7 (x86_64) with Python 3.15 on 2026-12-20: **383 passed, 5 skipped** (a
Linux-only root check, and four AWS tests that need `boto3`). Ruff lint and format are clean, and
`agenttrust demo run` passes 21/21 from the built wheel in a clean environment.
CI on every pull request runs 12 jobs:

- Linux with Python 3.11 to 3.14;
- macOS;
- Windows (experimental);
- lint;
- a minimal install without optional dependencies;
- broker isolation under systemd (Linux) and launchd (macOS);
- deep property-based fuzzing;
- `agent-harness`: offline run of the internal agent workflow.

### 0.2.1 (2026-12-03)

211 passed on Python 3.11.18, 3.13.18 and 3.15.0.

Regression evidence: the four new 0.2.1 test files were also run against the unmodified 0.2.0 code.
38 of their 48 tests failed there, including every continuation and capability test and the
recovery scenario that re-enabled a revoked mandate. They pass on 0.2.1.

Boundary experiments for the 0.3.0 design are scripts, not CI tests: `tools/boundary-checks/`
(results recorded in [BROKER_ARCHITECTURE.md](BROKER_ARCHITECTURE.md)).

GitHub Actions runs Linux 3.11 to 3.14, macOS 3.13, Windows 3.13 (experimental, allowed to fail),
lint, and a minimal install without the MCP SDK.

**Manual verification** (not automated, needs a Claude account): the Claude Code runtime test
described in [CLAUDE_CODE.md](CLAUDE_CODE.md). The Codex integration is not verified.

## Property-based fuzzing

`tests/test_properties.py` (Hypothesis) states security invariants over generated inputs: parsing
never fails open, canonical paths never escape, anything an allow accepts the same deny catches,
evaluation never raises and allows only with a matching rule, and sanitized calls carry only
allowlisted fields. Every run uses 200 examples per property. The CI `fuzz` job uses
`HYPOTHESIS_PROFILE=deep` (20,000). The deep run found the `./~` canonicalization defect fixed in
this release.

## Writing tests

- Every new allow path needs a matching negative test.
- Security-relevant behavior belongs in `test_proxy.py` (end to end over stdio), not only in unit
  tests.
- Never use real credentials or real cloud resources. Use synthetic values that cannot be mistaken
  for real secrets.
