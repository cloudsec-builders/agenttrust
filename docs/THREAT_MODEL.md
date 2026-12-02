# Threat model

Scope: AgentTrust 0.2.0, the local MCP enforcement proxy (`agenttrust serve`), mandate issuance and
verification, local revocation, and the decision log.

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

- **Untrusted:** everything the agent sends, including tool names, arguments, `clientInfo` and
  `_meta`. It all passes through MCP messages, so prompt injection can shape it.
- **Trusted:** the `agenttrust serve` command line written by the developer (agent identity, server
  profile, optional pinned mandate), the AgentTrust home directory, the system clock, and the
  `cryptography` library.
- **Partially trusted:** the downstream MCP server. AgentTrust relays its responses and tool
  descriptions, but drops unsolicited responses, blocked server requests and non-tool
  notifications.

**Central assumption:** the agent cannot write to, or read the secrets in, the AgentTrust home. It
also has no other route to the downstream capability or its credentials. When this assumption fails,
AgentTrust is a guardrail, not an enforcement boundary.

## Threats and mitigations

| # | Threat | Mitigation in 0.2.0 | Residual risk |
|---|---|---|---|
| T1 | **Prompt injection** convinces the agent to perform a harmful action | Decisions are deterministic and come only from the signed mandate. No model output is consulted. Denial messages say the decision cannot be overridden from the conversation. | Harmful actions that fall *within* the granted scope remain possible. Keep grants narrow. |
| T2 | **Identity spoofing**: the agent claims to be another agent | Identity comes from the `--agent` flag in the client configuration. `clientInfo`/`_meta` are recorded, never trusted. The proxy refuses to start if the mandate subject differs. | Any process that can launch `agenttrust serve` can choose `--agent`. Identity is configuration, not cryptographic attestation of the agent process. |
| T3 | **Mandate modification** | Ed25519 signature over the canonical JSON with a domain-separation prefix. Unknown fields are rejected. Mandate verified at startup and held in memory. | Whoever can read the issuer key or write `trusted_keys/` can mint mandates (see test `test_limitation_same_user_can_trust_its_own_key`). |
| T4 | **Authorization bypass via other MCP features** | Client methods allowlisted (`initialize`, `ping`, `server/discover`, `tools/list`, `tools/call`, `logging/setLevel`, `subscriptions/listen`). Resources, prompts, completions, tasks and unknown methods are refused. Server capabilities are reduced to `tools`/`logging`. | `subscriptions/listen` is relayed without inspecting its parameters. It only produces notifications, and non-tool notifications are dropped. |
| T5 | **Bypass outside the proxy** (shell, other MCP servers, direct API calls) | Out of scope for the proxy. Documented hardening: Claude Code sandbox `denyRead`/`denyWrite` on the home, `Read`/`Edit` deny rules, and no direct registration of the downstream server. | **Real.** If the agent has a shell with network access and credentials, AgentTrust does not stop it. |
| T6 | **Credential theft** | Downstream credentials live in the profile (`config.toml`, 0600) and are passed only to the downstream process. The downstream server gets a minimal environment by default, so the agent runtime's environment is not inherited. Credentials are never logged. | Same-user processes can read `config.toml` (test `test_limitation_same_user_can_read_downstream_credentials`). Prefer short-lived credentials. |
| T7 | **Parameter manipulation**: extra or altered arguments | Allow rules deny any argument not listed (`additional_arguments = "deny"` by default). Matching is type-strict (`1` ≠ `true` ≠ `"1"`). The proxy forwards the exact object it evaluated. | A rule with `additional_arguments = "allow"` or `{"any": true}` grants what it says. |
| T8 | **Canonicalization** (`./a`, `a//b`, `A` vs `a`, Unicode) | Path operators canonicalize strictly: control characters, backslashes, non-NFC input, absolute, home and drive paths, and `..` are all rejected. Allow matching is exact. Deny matching is case-folded and NFC-normalized, so a deny also catches case variants. Duplicate JSON keys are rejected, so no parser differential between proxy and server. | Non-path string constraints are exact byte matches. The server may interpret values differently (e.g. URL encoding). |
| T9 | **Path traversal** | `..` and absolute paths are refused before forwarding. The demo server also confines itself and refuses symlinks. | AgentTrust cannot resolve symlinks on the server side. A symlink inside an allowed directory can point elsewhere unless the server refuses it. |
| T10 | **Replay** | There are no bearer tokens to replay inside a session. Each call is evaluated independently against current expiry and revocation. Mandates are bound to agent, server and optionally session. | A mandate file copied to another machine that trusts the same key stays valid until expiry or revocation on *that* machine (revocation is local). |
| T11 | **TOCTOU** | The decision and the forwarded message use the same parsed object. Revocation is read on every call. | Between the decision and execution, the server's state can change (e.g. a file is swapped for a symlink). Expiry is checked at call time, not completion time. |
| T12 | **Expiration and revocation failures** | Expiry is checked on every call. Missing, corrupt or unreadable revocation state denies every call (`revocation_state_unavailable`). TTL capped at 30 days. | Relies on the system clock. Deleting `revocations.json` is detected, but rewriting it with valid empty content is not (test `test_limitation_same_user_can_unrevoke`). |
| T13 | **Malicious MCP server** | Responses are relayed only for forwarded requests. Server `sampling/createMessage` is refused and the client's `sampling` capability is hidden from the server. Non-tool notifications are dropped. Oversized and malformed messages are dropped. Downstream crash means errors for pending calls and the proxy exits. | Tool descriptions and server `instructions` are relayed and can carry prompt injection. Results of allowed calls are relayed unmodified, including 2026-07-28 `input_required` results, whose embedded input requests are not inspected (a server ignoring the stripped `sampling` capability could still ask the client for sampling this way). Elicitation requests reach the user. |
| T14 | **Decision-log tampering** | SHA-256 hash chain with sequence numbers. `agenttrust log verify` detects edits, deletions, reordering and corrupt tails. Log files are created 0600 without following symlinks. | A writer who recomputes the whole chain is not detected. Truncating the end of the file is not detected unless the head hash was recorded elsewhere. This is a decision log, not evidence. |
| T15 | **Fail-open behavior** | Every exception in the decision path denies. An allow that cannot be logged is turned into a deny (`audit_unavailable`). Batches, invalid IDs, duplicate in-flight IDs and `tools/call` notifications are refused. The proxy does not start without a valid mandate. | A bug in the proxy itself. Mitigated by tests, not formally verified. |
| T16 | **Excessive permissions** | Default deny. Tools without an allow rule are hidden. No wildcards. TTL defaults to 1 hour. `mandate inspect` shows the effective rules. | Policy authors can still write broad rules (`any`, `path_under: "."`). |

## Tested bypass attempts

| Attempt | Result | Test |
|---|---|---|
| Call a tool hidden from `tools/list` | denied, not forwarded | `test_proxy.py::test_allowed_call_is_forwarded_and_denied_call_is_not` |
| Read data through `resources/read` instead of a tool | refused, not forwarded | `test_proxy.py::test_non_tool_methods_refused_and_not_forwarded`, `test_sdk_interop.py` |
| Duplicate JSON keys to confuse parsers | parse error, not forwarded | `test_proxy.py::test_malformed_traffic_is_rejected_not_forwarded` |
| JSON-RPC batch / `tools/call` as notification | refused / dropped | same |
| Claim another identity via `clientInfo`, `_meta` or arguments | no effect | `test_proxy.py::test_client_identity_claims_are_not_trusted`, `test_policy.py` |
| Use a mandate for another agent | proxy refuses to start | `test_proxy.py::test_wrong_agent_or_server_refuses_to_start` |
| Edit or forge a mandate file | proxy refuses to start | demo step 8d, `test_signing_revocation_audit.py` |
| Server asks the client's LLM for sampling | refused | `test_proxy.py::test_sampling_blocked_and_capability_stripped` |
| Read agent-side credentials from the downstream environment | not inherited | `test_proxy.py::test_downstream_env_is_minimal` |
| Same-user process reads `config.toml` credentials | **possible** | `test_bypass_limitations.py` |
| Same-user process rewrites revocation state | **possible** | `test_bypass_limitations.py` |
| Same-user process adds its own trusted key | **possible** | `test_bypass_limitations.py` |

## Recommendations for deployment

1. Do not register the raw downstream server in the agent alongside the protected one.
2. Keep the AgentTrust home outside every workspace the agent can access. In Claude Code, enable
   the sandbox with `filesystem.denyRead`/`denyWrite` on the home, and add `Read`/`Edit` deny
   rules (`agenttrust mcp-config --client claude-code` prints them). The Claude Code sandbox covers
   Bash commands. The deny rules cover the built-in file tools. MCP servers, including the proxy,
   run outside the sandbox, which is why the proxy can still read the home.
3. The strongest setup runs the agent as a different OS user (or in a container) that cannot read
   the home at all, and has no network route to the downstream service except through the server.
4. Use short TTLs and short-lived downstream credentials.
5. Ship the decision log to storage the agent cannot write if you need audit evidence.
