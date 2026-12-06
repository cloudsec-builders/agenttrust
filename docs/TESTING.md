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

`tests/servers/recorder_server.py` is a stdlib MCP server that records every message it receives.
The proxy tests use it to assert what did *not* reach the downstream server.

## Current results (main, 0.3.0 unreleased)

Run locally on macOS 15.7 (x86_64) with Python 3.15 on 2026-12-06: **328 passed, 1 skipped** (the
skip is a Linux-only root check). Ruff lint and format are clean, and `agenttrust demo run` passes.
CI on every pull request runs 11 jobs:

- Linux with Python 3.11 to 3.14;
- macOS;
- Windows (experimental);
- lint;
- a minimal install without optional dependencies;
- broker isolation under systemd (Linux) and launchd (macOS);
- deep property-based fuzzing.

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
