# CLAUDE.md — working on AgentTrust

AgentTrust is a security product: a local MCP proxy that enforces signed, time-boxed, revocable
mandates on AI agent tool calls. Correctness of *denials* matters more than features.

## Commands

```bash
pip install -e ".[dev,interop]"
pytest                                   # ~20 s; spawns real stdio processes
ruff check src tests && ruff format src tests
agenttrust demo run                      # end-to-end check, ~4 s
```

## Layout

- `src/agenttrust/policy.py`: pure decision function. No I/O. Every new rule feature needs
  negative tests in `tests/test_policy.py`.
- `src/agenttrust/service.py`: `Authorizer`. The only place that turns errors into denials.
- `src/agenttrust/mcp/proxy.py`: the enforcement boundary. Protocol changes need tests in
  `tests/test_proxy.py` (real processes) and, if lifecycle-related, `tests/test_sdk_interop.py`.
- `src/agenttrust/broker.py`: broker socket, peer credentials, uid->agent mapping. Cross-user
  behavior is tested by `tools/boundary-checks/broker_isolation.sh` (CI job `broker-isolation`).
- Tools host (`agenttrust host`, also in `broker.py`): runs downstream servers as another user and
  holds their credentials. It never needs privileges: do not reintroduce setuid or capabilities.
- `src/agenttrust/legacy.py`: frozen version 1 behavior. Do not change it.
- `docs/THREAT_MODEL.md`: update it whenever a guarantee or limitation changes. Never document a
  guarantee without a test that substantiates it.
  `tests/test_bypass_limitations.py` pins the documented limitations.

## Invariants (do not break)

1. Fail closed: any exception, unreadable state or unwritable log means deny. Never forward a
   `tools/call` that was not explicitly allowed.
2. Identity and server binding come from the `serve` command line or, in broker mode, from the
   kernel-reported peer uid mapped in `broker.toml`; never from MCP messages or the client hello.
3. The forwarded message is the exact object that was evaluated, rebuilt from allowlisted fields.
   New MCP fields or features are refused until explicitly supported and tested.
4. Every `tools/call` goes authorize -> confirm_forward -> outcome. Never present an allow as
   execution; never forward without a durable `forward` record.
5. Allow matching is strict, deny matching is loose.
6. No LLM call, network call or telemetry in the decision path. No new runtime dependencies without
   a strong reason. Crypto only through `cryptography`.
7. Never log raw tool arguments, results or credentials. Agent-facing messages use fixed templates.
8. Revocation state is only ever replaced by a complete, validated document, atomically, with a
   higher `sequence`. No interface may remove a revocation.
9. A broker never holds an issuer private key, and only uses mandates bound to its instance id and
   signed by a scoped issuer.
10. Never use real credentials or real cloud resources in tests or examples.

## Security review (automatic, never wait to be asked)

Before any commit or PR that touches `src/agenttrust/`, `docs/THREAT_MODEL.md` or `.github/workflows/`, run the
`agenttrust-security-review` skill on the diff and fix blocking findings first. Docs-only or test-only changes skip it.

## Conventions

- Python 3.11+, stdlib first. Line length 120, ruff rules in `pyproject.toml`.
- Public behavior changes go in `CHANGELOG.md`. Breaking changes are called out explicitly.
