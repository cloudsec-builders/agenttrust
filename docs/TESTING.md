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
| `tests/test_legacy_v1.py` | Version 1 behavior and CLI exit codes, unchanged from 0.1.0 |

`tests/servers/recorder_server.py` is a stdlib MCP server that records every message it receives.
The proxy tests use it to assert what did *not* reach the downstream server.

## Results for this release

Run locally on macOS 15 (x86_64) on 2026-12-02:

| Python | Result |
|---|---|
| 3.11.18 | all passed |
| 3.13.18 | all passed |
| 3.15.0 | all passed |

GitHub Actions runs Linux 3.11 to 3.14, macOS 3.13, Windows 3.13 (experimental, allowed to fail),
lint, and a minimal install without the MCP SDK.

**Manual verification** (not automated, needs a Claude account): the Claude Code runtime test
described in [CLAUDE_CODE.md](CLAUDE_CODE.md). The Codex integration is not verified.

## Writing tests

- Every new allow path needs a matching negative test.
- Security-relevant behavior belongs in `test_proxy.py` (end to end over stdio), not only in unit
  tests.
- Never use real credentials or real cloud resources. Use synthetic values that cannot be mistaken
  for real secrets.
