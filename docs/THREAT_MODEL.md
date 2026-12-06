# Threat model

Scope: AgentTrust 0.3.0 (0.2.1 hardening plus broker mode), the local MCP enforcement proxy (`agenttrust serve`), mandate issuance and
verification, local revocation, and the decision log.

> **AgentTrust does not protect capabilities reachable outside its MCP enforcement boundary.**
> It controls MCP tool calls that pass through `agenttrust serve`, and nothing else. A shell, other MCP
> servers, direct network or API access, and credentials the agent can read are all outside that
> boundary. Processes running as the same OS user as AgentTrust can also read or rewrite its state
> (see AT-01, AT-02).

## Assets

1. The capabilities behind the downstream MCP servers: files, repositories, cloud APIs.
2. The credentials those servers use (stored in server profiles in `config.toml`).
3. Mandate integrity: what is granted, to whom, until when.
4. Revocation state.
5. The decision log.

## Trust boundaries

```text
 untrusted                          trusted computing base                 partially trusted
┌──────────────────────┐  stdio   ┌───────────────────────────────┐ stdio ┌──────────────────────┐
│ LLM + agent runtime  │ ───────▶ │ agenttrust serve              │ ────▶ │ downstream MCP server │
│ (tool calls, args,   │          │  + ~/.agenttrust (keys, trust │       │ (must confine itself) │
│  clientInfo, _meta)  │ ◀─────── │    store, mandates, config,   │ ◀──── │                       │
└──────────────────────┘          │    revocations, decision log) │       └──────────────────────┘
                                  └───────────────────────────────┘
```

- **Untrusted:** everything the agent sends, including tool names, arguments, `clientInfo`,
  `_meta` and continuation fields. Prompt injection can shape all of it.
- **Trusted:** the `agenttrust serve` command line written by the developer (agent identity, server
  profile, optional pinned mandate), the AgentTrust home directory, the system clock, and the
  `cryptography` library.
- **Partially trusted:** the downstream MCP server. Its responses are validated (`resultType`,
  shape), and it cannot reach the client except through `ping` and tool-related notifications.

**Central assumption:** the agent cannot write to, or read the secrets in, the AgentTrust home. It
also has no other route to the downstream capability or its credentials. In 0.2.1 the agent
usually runs as the same OS user, so this assumption rests on the agent runtime's own sandbox
(e.g. Claude Code's), not on an OS boundary. The 0.3.0 broker
([BROKER_ARCHITECTURE.md](BROKER_ARCHITECTURE.md)) moves it onto a separate OS user.

## Audit findings (Codex audit, AT-01 to AT-10)

| ID | Finding | Status in 0.2.1 | Evidence |
|---|---|---|---|
| AT-01 | Bypass through capabilities outside the proxy | **Not fixed** (out of scope for a proxy). Documented. Design in BROKER_ARCHITECTURE.md. | `tests/test_bypass_limitations.py` |
| AT-02 | Secrets and keys readable by same-user agents | **Not fixed in `serve` mode.** In broker mode (B1, B3; Linux and macOS) the agent runs as another OS user and cannot read credentials, revocation state, the trust store, or the broker's environment (and, on Linux, its memory; the memory check has no macOS equivalent in the acceptance script). The issuer private key is not on the broker at all; it stays in the human's account. Server credentials live only in the tools host (B2), out of reach of both the agent and the broker. | `tests/test_bypass_limitations.py`, `tools/boundary-checks/` |
| AT-03 | Protocol fields beyond name/arguments forwarded unchecked | **Fixed** (see "MCP coverage") | `tests/test_mcp_coverage.py` |
| AT-04 | Revocation timing unspecified | **Fixed and specified** (see "When revocation takes effect") | `tests/test_revocation_timing.py` |
| AT-05 | Revocation recovery published an intermediate permissive state | **Fixed** | `tests/test_revocation_recovery.py` |
| AT-06 | Identity is configuration, issuer scope unlimited | **Fixed in broker mode** (B1, B3): identity from the kernel peer uid; issuer scopes (principal, agents, servers, max TTL, not-after) and audience binding to the broker instance. `serve` mode: scopes enforced when configured; identity still configuration. | `tests/test_broker.py`, `tests/test_issuers.py`, `tools/boundary-checks/broker_isolation.sh` |
| AT-07 | Downstream server identity and tool definitions not pinned | **Tool definitions: fixed** for mandates issued with `--pin-tools` (B4); changed tools are hidden and denied. **Server executable pinning: done** (B2, `server add --pin`). Behavior changes behind an identical definition are not detectable. | `tests/test_tool_pinning.py` |
| AT-08 | Server-to-client interactions and prompt injection | **Partially fixed.** All server-initiated requests except `ping` are refused, client capabilities are hidden, `input_required` is not relayed. Tool descriptions and `instructions` are still relayed (prompt-injection vector). | `tests/test_mcp_coverage.py` |
| AT-09 | Replay, operation identity, idempotency | **Not fixed.** Calls now carry a `call_id` in the log, but not downstream. Design in BROKER_ARCHITECTURE.md. | — |
| AT-10 | Decision log could be read as proof of execution; data exposure | **Fixed** (see "Decision log") | `tests/test_audit_model.py` |

## MCP coverage (AT-03)

The proxy relays only a validated subset of MCP. Any request is rebuilt from an allowlist of fields
before it is forwarded, so unknown fields never reach the downstream server.

- `tools/call` accepts only `name` (non-empty string), `arguments` (object, optional) and `_meta`.
  Anything else is rejected with `-32602` before authorization and never forwarded:
  `inputResponses`, `requestState` (2026-07-28 multi-round-trip continuation), `task` (task
  augmentation) and any unexpected field. **0.2.1 fails closed on multi-round-trip interactions
  instead of supporting them partially.**
- `_meta` keeps only `progressToken` and the standard keys `io.modelcontextprotocol/protocolVersion`,
  `clientCapabilities`, `clientInfo` and `logLevel`. `clientCapabilities` is replaced by `{}`, as
  are the `initialize` capabilities. A compliant server therefore never asks for sampling,
  elicitation or roots, and never creates tasks.
- Results with a `resultType` other than `complete` are not relayed. For `tools/call`, the client
  gets an `isError` result:
  - `input_required`: the server's embedded input requests and `requestState` are dropped.
  - `task`: the client is told the operation may still run downstream.
- Server-to-client requests other than `ping` (`roots/list`, `elicitation/create`,
  `sampling/createMessage`, anything else) are answered with `-32601` by the proxy and never reach
  the client.
- Protocol versions:
  - Modern requests must carry `2026-07-28` (otherwise `-32022` with the supported list).
  - Handshake-era sessions must negotiate one of 2024-11-05, 2025-03-26, 2025-06-18 or 2025-11-25.
    An unsupported negotiated version refuses the session.
  - Requests are refused until a supported version is established.
  - `server/discover` results are filtered to supported versions.
- Tools that declare `execution.taskSupport: "required"` are hidden.
- `subscriptions/listen` is no longer relayed. 2026-07-28 clients therefore do not receive
  `notifications/tools/list_changed` and should re-list tools after reconnecting.

The exact supported surface is listed in [MCP_INTEGRATION.md](MCP_INTEGRATION.md).

## When revocation takes effect (AT-04)

Revocation and expiry are checked twice for every call. The first check is during authorization.
The second is immediately before the request is written to the downstream server, after the
authorization record has been made durable. A revocation is *committed* when
`agenttrust revoke` has atomically replaced `revocations.json`.

| Moment the revocation is committed | Effect | Test |
|---|---|---|
| Before a new call is authorized | Denied (`revoked`), not forwarded | `test_new_call_after_revocation_is_denied` |
| After authorization, before the forward check | Not forwarded. Log: `authorization allow`, then `forward aborted (revoked)` | `test_revoked_after_authorization_before_forwarding_is_not_forwarded` |
| Expiry passes between authorization and forwarding | Not forwarded (`expired`) | `test_expired_after_authorization_before_forwarding_is_not_forwarded` |
| After the forward check, during the write to the downstream pipe | **Forwarded.** This window contains no I/O other than the pipe write. | (not closable without a lock shared with `revoke`; see broker design) |
| While the operation executes downstream | **Not cancelled.** The result is relayed. The `outcome` record has `mandate_revoked_at_outcome: true`. | `test_revocation_during_execution_does_not_cancel_and_result_is_relayed` |
| A response arrives after revocation | Relayed. Withholding it would not undo the operation. | same |
| The client sends `notifications/cancelled` | Forwarded and recorded as `cancel_requested`. Whether the server stops depends on the server. | `test_cancellation_is_only_requested` |

AgentTrust never claims retroactive cancellation. A revocation stops what has not been forwarded;
it does not undo or interrupt what has.

## Revocation state integrity and recovery (AT-05)

- Every change builds the complete new state and publishes it with one atomic `os.replace` under
  an exclusive file lock, followed by a directory fsync. Readers see the old or the new state,
  never a partial one. Concurrent revocations from several processes are all kept (tested with
  4 processes × 20 revocations on POSIX; Windows has no `flock` and is best effort).
- **Recovery** (`agenttrust init` when `revocations.json` is missing, or
  `agenttrust init --recover-revocations` when it is corrupt):
  - publishes, in a single atomic step, a state that lists every mandate file in the home *and*
    sets `revoked_issued_before` to the recovery time;
  - the cutoff revokes every mandate issued at or before that time, by its signed `issued_at`,
    including mandates whose files were deleted but which a running proxy still holds in memory;
  - until publication completes, the state is missing and every call is denied;
  - an interrupted recovery leaves the state missing (fail closed) and can be re-run;
  - a corrupt file is kept as `revocations.json.corrupt-<timestamp>`.
- An empty state is only ever created for a brand-new home (no trusted key existed before).
- `agenttrust revoke --all` sets the same cutoff without recovery, as a local "panic button".
- The state format is now version 2. 0.2.0 readers reject it, so a 0.2.0 proxy left running denies
  instead of ignoring the cutoff.
- Remaining limitation: a same-user process can still rewrite the file with valid content
  (`test_limitation_same_user_can_unrevoke`).

## Decision log (AT-10)

Each tool call produces up to three records, correlated by `call_id`:

| Record | Meaning | What it does **not** mean |
|---|---|---|
| `authorization` | The policy decision (`allow`/`deny`, reason, rule) | An allow is not evidence that anything ran |
| `forward` | `forwarded`: the request was handed to the downstream server; `aborted`: re-check failed, nothing was sent | Forwarded does not mean the server executed it |
| `outcome` | What the downstream server *reported*: `completed`, `tool_error`, `protocol_error`, `input_required_rejected`, `task_rejected`, `invalid_result`, `cancel_requested`, or `unknown` (no answer, e.g. the server crashed or the proxy stopped) | A server's `completed` is its own claim, not independent verification |

If the `authorization` or `forward` record cannot be written, the call is not forwarded. An
`outcome` that cannot be written is lost (the operation already happened); `agenttrust log verify`
still verifies the chain. If the proxy process is killed without a chance to clean up (observed:
Claude Code 2.1.334 ends it without a final `proxy_stop` record), calls in flight get no `outcome`
record. **A `forwarded` call without an `outcome` must be read as `unknown`.**

**Data minimization and redaction:**

- Logged: tool name, argument *names*, SHA-256 of the arguments, the values of arguments the
  mandate constrains (not `any`), decision, reason, rule index, call id, outcome, result size and
  error code.
- Never logged: raw arguments, unconstrained argument values, result contents, downstream stderr.
- Constrained values are redacted (replaced by their SHA-256) when longer than 200 characters,
  not a string or integer, or when they match a credential pattern: AWS access keys, GitHub
  tokens, `sk-` keys, Slack tokens, private-key headers, `password=`/`secret=`/`token=`/`api_key=`.
- **Agent-facing denial messages** are fixed templates per reason code. The only exception is an
  explicit deny, which may include the rule `description` written by the mandate author. Internal
  details (file paths, parser errors, mandate ids, the agent's own argument values) stay in the
  local log.
- Tool descriptions shown to the agent are annotated with the argument values the mandate
  allows. This reveals the grant to the agent, by design.
- Downstream stderr is copied to the proxy's stderr, which the MCP client may store in its own
  logs. AgentTrust does not filter it.

**Evidence value:** the log is a hash-chained local journal. It detects naive edits, deletions,
reordering and corrupt tails. It does **not** resist an attacker who can write the file and
recompute the chain, and it does not detect truncation at the end unless the head hash was
recorded elsewhere. It is not tamper-proof audit evidence.

## Threats and mitigations

| # | Threat | Mitigation in 0.2.1 | Residual risk |
|---|---|---|---|
| T1 | **Prompt injection** convinces the agent to perform a harmful action | Decisions are deterministic and come only from the signed mandate. | Harmful actions that fall *within* the granted scope remain possible. Tool descriptions, server `instructions` and tool results can carry injected text (AT-08). |
| T2 | **Identity spoofing** | Identity comes from the `--agent` flag in the client configuration. `clientInfo`/`_meta` are never trusted. The proxy refuses to start if the mandate subject differs. | Any process that can launch `agenttrust serve` can choose `--agent` (AT-06). |
| T3 | **Mandate modification** | Ed25519 signature, canonical JSON, domain separation, strict schema, verified at startup. | Whoever can read the issuer key or write `trusted_keys/` can mint mandates (AT-02, AT-06). |
| T4 | **Bypass via other MCP features or protocol fields** | Method allowlist, per-method field allowlist, `_meta` allowlist, continuation and task fields rejected, `resultType` validation, server requests limited to `ping`, version validation. | New MCP features are refused until explicitly supported. Results of allowed calls are relayed unmodified. |
| T5 | **Bypass outside the proxy** | Documented hardening (Claude Code sandbox and deny rules). | **Real** (AT-01). |
| T6 | **Credential theft** (with per-session credentials: a stolen credential is short-lived and narrowed to the mandate; see CREDENTIALS.md) | Credentials are passed only to the downstream process, with a minimal environment, and are never logged. | Same-user processes can read `config.toml` (AT-02). |
| T7 | **Parameter manipulation** | Unlisted arguments denied by default. Type-strict matching. The exact validated object is forwarded. | Broad rules (`any`, `additional_arguments = "allow"`) grant what they say. |
| T8 | **Canonicalization** | Strict path canonicalization for allows, case-folded matching for denies, duplicate JSON keys rejected. | Servers may interpret non-path strings differently. |
| T9 | **Path traversal** | `..` and absolute paths refused before forwarding. | Server-side symlinks are invisible to the proxy. |
| T10 | **Replay** | Each call is evaluated independently. Continuation state cannot be replayed through the proxy (rejected). Mandates are bound to agent, server, and optionally session. | No idempotency keys and no per-mandate call budgets. A copied mandate stays valid on another machine that trusts the key (AT-09). |
| T11 | **TOCTOU** | Same parsed object evaluated and forwarded. Revocation and expiry re-checked immediately before forwarding. | The pipe-write window above. Downstream state can change between check and use. |
| T12 | **Expiration and revocation failures** | Checked twice per call. Missing or corrupt state denies. Atomic, conservative recovery. | System clock trusted. Same-user rewrite of the state. |
| T13 | **Malicious MCP server** | Unsolicited responses dropped. Server requests other than `ping` refused. Non-`complete` results not relayed. Malformed and oversized messages dropped. Crash means `unknown` outcomes and errors. | Tool descriptions and `instructions` relayed. No tool-definition pinning (AT-07). |
| T14 | **Decision-log tampering** | Hash chain, `log verify`, 0600 files, no symlink following. | Whole-chain rewrite, tail truncation. |
| T15 | **Fail-open behavior** | Every error path denies. Allows and forwards that cannot be logged are not executed. | Bugs in the proxy. Mitigated by tests, not formally verified. |
| T16 | **Excessive permissions** | Default deny, hidden tools, no wildcards, 1 h default TTL. | Broad rules written by the policy author. |

## Observation mode

`serve --observe` deliberately forwards calls that are denied only because the mandate does not
plan them (`tool_not_permitted`, `argument_not_permitted`). It exists to write policies. It is:

- limited to 1 hour and to `serve` (the broker has no such mode);
- announced on stderr and in the log (`observe_mode_started`, `reason: observed`, `would_deny`);
- unable to bypass explicit denies, path validation, expiry, revocation, pinning or the protocol
  checks.

It logs argument values for observed calls, redacted when long or secret-like, which is more than
enforcement mode logs. Use it with test data only (`tests/test_policy_tools.py`).

## Tested bypass attempts

| Attempt | Result | Test |
|---|---|---|
| Call a tool hidden from `tools/list` | denied, not forwarded | `test_proxy.py` |
| Read data through `resources/read` | refused, not forwarded | `test_proxy.py`, `test_sdk_interop.py` |
| Continue a call with forged `requestState` / `inputResponses` | refused, not forwarded | `test_mcp_coverage.py` |
| Smuggle `task` or unknown fields into `tools/call` | refused, not forwarded | `test_mcp_coverage.py` |
| Smuggle vendor `_meta` keys or client capabilities downstream | stripped | `test_mcp_coverage.py` |
| Server asks the client for sampling, elicitation or roots | refused by the proxy | `test_mcp_coverage.py` |
| Server returns `input_required` or a task | not relayed | `test_mcp_coverage.py` |
| Unknown protocol version | refused | `test_mcp_coverage.py` |
| Duplicate JSON keys, batches, notification calls | refused / dropped | `test_proxy.py` |
| Claim another identity via `clientInfo`, `_meta` or arguments | no effect | `test_proxy.py`, `test_policy.py` |
| Revoke, then delete the revocation file and the mandate file | still revoked after recovery | `test_revocation_recovery.py` |
| Same-user process reads `config.toml` credentials | **possible** | `test_bypass_limitations.py` |
| Same-user process rewrites revocation state | **possible** | `test_bypass_limitations.py` |
| Same-user process adds its own trusted key | **possible** | `test_bypass_limitations.py` |

## Recommendations for deployment

1. Do not register the raw downstream server in the agent alongside the protected one.
2. Keep the AgentTrust home outside every workspace the agent can access. In Claude Code, enable
   the sandbox with `filesystem.denyRead`/`denyWrite` on the home and add `Read`/`Edit` deny rules
   (`agenttrust mcp-config --client claude-code` prints them). The sandbox covers Bash; the deny
   rules cover the built-in file tools. MCP servers, including the proxy, run outside the sandbox.
3. The strongest available setup runs the agent as a different OS user (or a VM) that cannot read
   the home, has no root or passwordless `sudo`, and has no network route to the downstream service
   except through the server. A container is not enough if the agent can reach the container runtime
   (`tools/boundary-checks/container_same_user.sh`).
4. Use short TTLs and short-lived downstream credentials.
5. Ship the decision log to storage the agent cannot write if you need audit evidence.
