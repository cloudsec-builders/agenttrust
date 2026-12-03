# Architecture

## Overview

```text
┌──────────────┐ stdio  ┌─────────────────────────── agenttrust serve ───────────────────────────┐ stdio ┌────────────┐
│ MCP client   │ ─────▶ │ mcp/proxy.py  McpProxy                                                  │ ────▶ │ downstream │
│ Claude Code, │        │   method allowlist · tools/list filter · capability filter             │       │ MCP server │
│ Codex, SDK   │ ◀───── │   tools/call ──▶ service.py Authorizer (AuthorizationBackend)           │ ◀──── │ (profile)  │
└──────────────┘        │                   ├─ policy.py evaluate()   pure, deterministic        │       └────────────┘
                        │                   ├─ revocation.py          read on every call         │
                        │                   ├─ audit.py DecisionLog   hash-chained JSONL          │
                        │                   └─ mandate.py + signing.py  verified once at start   │
                        └──────────────────────────────────────────────────────────────────────────┘
                                         config.py Home: ~/.agenttrust (TCB)
```

## Modules (`src/agenttrust/`)

| Module | Responsibility |
|---|---|
| `mandate.py` | Version 2 mandate model, strict schema validation, building a mandate from a policy file |
| `paths.py` | Canonicalization of path-like arguments (strict for allow, loose for deny) |
| `policy.py` | `evaluate()`: pure decision function (no I/O, no clock of its own) |
| `signing.py` | Ed25519 issuance and verification with `cryptography`, key ids, trust store loading |
| `service.py` | `Authorizer`: combines mandate, trusted context, revocation, clock and log. Every failure denies. `AuthorizationBackend` protocol (authorize → confirm forward → record outcome). Agent-facing denial templates. |
| `revocation.py` | Local revocation list (`revocations.json`, format 2 with an optional issued-before cutoff), complete-state atomic publication under a lock, conservative recovery, fail-closed reads |
| `audit.py` | Hash-chained decision log, verification, redaction of logged values |
| `config.py` | Home directory layout, `config.toml` (issuer, server profiles), minimal downstream environment |
| `mcp/jsonrpc.py` | Newline-delimited JSON-RPC framing with size limits and strict parsing |
| `mcp/proxy.py` | The enforcement proxy |
| `mcp/client.py` | Minimal stdio MCP client (demo and tests) |
| `integrations/clients.py` | Configuration snippets for Claude Code, Codex and generic `mcpServers` JSON |
| `demo/` | Synthetic file-system MCP server and the scripted end-to-end scenario |
| `ops.py` | High-level operations shared by the CLI and demo (issue, inspect, revoke) |
| `cli.py` | `agenttrust` command |
| `legacy.py` | Version 1 evaluator, unchanged, for compatibility |

## Request flow for `tools/call`

1. The client writes one JSON line to the proxy's stdin.
2. `jsonrpc.decode` parses it strictly: duplicate keys, NaN/Infinity and oversized lines are
   rejected.
3. Envelope checks: no batches, valid id type, no duplicate in-flight id, method on the allowlist.
4. `_sanitize_request` rebuilds the request from allowlisted fields:
   - `tools/call` may only carry `name`, `arguments` (object) and `_meta`; anything else, including
     `inputResponses`, `requestState` and `task`, is rejected;
   - `_meta` is reduced to standard keys, with client capabilities set to `{}`;
   - the protocol version is validated.
5. `Authorizer.authorize_tool_call(name, arguments, call_id)`:
   1. read `revocations.json` (deny if unreadable);
   2. `policy.evaluate()` against the in-memory mandate, the trusted context (`--agent`,
      `--server`, `--session`) and the current time;
   3. append an `authorization` record; if that fails, an allow becomes `audit_unavailable`.
6. `Authorizer.confirm_forward(call_id)`: re-read revocation state and the clock, then append a
   `forward` record. A revocation or expiry since step 5, or a failure to record, aborts here.
7. Forward: the rebuilt object from step 4 is written to the downstream server. The id is
   remembered so that only the matching response is relayed back.
8. Response:
   - Results with `resultType` other than `complete` are not relayed.
   - `Authorizer.record_outcome` writes an `outcome` record (`completed`, `tool_error`,
     `protocol_error`, ... or `unknown` if no response ever arrives).
9. Deny or abort: the proxy answers with an `isError` result built from a fixed per-reason
   template. Nothing is sent downstream.

## Lifecycle support

The proxy relays both MCP lifecycles without terminating either: the handshake era (`initialize` →
`notifications/initialized`, versions 2024-11-05 to 2025-11-25) and the stateless era (2026-07-28,
`server/discover` and per-request `_meta`). It rewrites only:

- `initialize` / `server/discover` results: server capabilities reduced to `tools` and `logging`;
- the client's `initialize` capabilities and `_meta` client capabilities: `sampling` removed;
- `tools/list` results: filtered and annotated.

Version negotiation itself is between client and server. Interop is tested with the official MCP
Python SDK in both modes.

## Design decisions

- **Stdlib proxy instead of the MCP SDK.** The proxy needs to relay messages, not implement a
  server. A small relay with a strict allowlist has no runtime dependencies, supports both
  lifecycles at once, and keeps the trusted code small. The official SDK is used in tests to check
  protocol behavior.
- **`cryptography` for signatures.** No custom cryptography. Ed25519 has small keys and
  deterministic signatures.
- **Mandate verified once, revocation checked on every call.** A running session cannot pick up a
  modified mandate file, and a revocation takes effect on the next call without a restart.
- **Identity from configuration.** The only identity input is the command line the developer
  wrote into the MCP client configuration.
- **Widen denies, narrow allows.** Ambiguous input never matches an allow and always matches a deny.
- **No database or daemon.** All state is in files under one directory.

## Isolation (0.3.0)

See [BROKER_ARCHITECTURE.md](BROKER_ARCHITECTURE.md) for the planned move of the trusted parts to a
separate OS user behind an authenticated local socket.

## Extension points toward a managed service

The free product is complete on its own. A future service can plug in behind the same interfaces:

| Interface | Local implementation | Possible managed implementation |
|---|---|---|
| `AuthorizationBackend` | `Authorizer` (local files) | Remote decision API, central policy, human approval for flagged calls |
| Trust store (`trusted_keys/`) | Local public keys | Organization issuer keys, rotation |
| Revocation store | `revocations.json` | Fleet-wide revocation feed (pull, signed) |
| Decision log | Local hash-chained JSONL | Forwarding to append-only central storage, retention, reports |
| Mandate issuance | `agenttrust mandate issue` with a local key | Organization issuance with SSO identity and approval workflow |

Essential protections (default deny, signatures, revocation, fail-closed proxy) stay in the free
product.
