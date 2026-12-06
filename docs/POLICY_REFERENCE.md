# Policy and mandate reference

A **policy file** is what you write. A **mandate** is what `agenttrust mandate issue` produces from
it: the policy plus an id, the issuing principal, a validity window and an Ed25519 signature.

## Policy file (JSON or TOML)

```json
{
  "subject": {"agent": "claude-code"},
  "server": "demo-fs",
  "purpose": "Read the docs and update notes/TODO.md",
  "rules": [
    {"effect": "allow", "tool": "read_file",
     "arguments": {"path": {"path_one_of": ["README.md", "src/app.py"]}}},
    {"effect": "allow", "tool": "write_file",
     "arguments": {"path": {"path_equals": "notes/TODO.md"}, "content": {"any": true}}},
    {"effect": "deny", "tool": "delete_directory", "description": "Never delegated"}
  ]
}
```

| Field | Required | Meaning |
|---|---|---|
| `subject.agent` | yes | Agent identity. Must equal the `--agent` given to `agenttrust serve`. `[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}` |
| `subject.session` | no | Session binding. The proxy must be started with the same `--session`. |
| `server` | yes | Name of the downstream server profile (`agenttrust server add NAME`). |
| `purpose` | yes | Human-readable reason, up to 500 characters. Shown by `mandate inspect`. |
| `rules` | yes | 1 to 256 rules. At least one must be `allow`. |

A policy file cannot set the issuer, the id or the validity window. Those come from the issuing
side (`config.toml` and `--ttl`).

## Rules

| Field | Required | Meaning |
|---|---|---|
| `effect` | yes | `allow` or `deny` |
| `tool` | yes | Exact MCP tool name. No wildcards. |
| `arguments` | no | Map of argument name to **one** constraint (below). |
| `additional_arguments` | no, allow rules only | `deny` (default): the call may not contain arguments that are not listed. `allow`: unlisted arguments are accepted with any value. |
| `description` | no | Shown to the agent in denial messages and in `mandate inspect`. |

## Constraints

| Operator | Allow rule matches when | Deny rule matches when |
|---|---|---|
| `{"equals": V}` | argument present and JSON-equal to `V` (type-strict) | equal, or equal after case-folding strings, or argument absent |
| `{"one_of": [V, ...]}` | equal to one of the values | same, for any value |
| `{"path_equals": "a/b"}` | the argument canonicalizes to exactly `a/b` | case-folded match, argument absent or not a valid path |
| `{"path_one_of": [...]}` | canonical path is in the list | as above |
| `{"path_under": "dir"}` | canonical path is `dir` or inside it (component-wise: `srcx` is not under `src`); `"."` = any valid relative path | as above |
| `{"any": true}` | always (the argument may also be omitted) | always |

**Path canonicalization.** `./a//b/` becomes `a/b`. The following are rejected and therefore never
allowed: empty strings, absolute paths (`/x`), home paths (`~`), drive letters (`C:`), backslashes,
control characters, `..` segments, non-NFC Unicode, and paths over 1024 characters. Paths written
in policies must already be canonical, otherwise issuance fails and suggests the canonical form.
If the agent supplies an argument that cannot be canonicalized, the call is denied with
`invalid_path`.

**Floats** are not allowed anywhere in a mandate (they have no unambiguous canonical form for
signing).

## Evaluation order

The first step that applies decides:

1. revoked (listed, or `issued_at` at or before a revocation cutoff set by recovery or `revoke --all`) → `revoked`
2. before `not_before` → `not_yet_valid`; at or after `expires_at` → `expired`
3. agent differs → `agent_mismatch`; session differs (if bound) → `session_mismatch`; server
   differs → `server_mismatch`
4. arguments not an object → `invalid_arguments`; a path argument cannot be canonicalized →
   `invalid_path`
5. any matching **deny** rule → `explicit_deny`
6. any matching **allow** rule → `explicit_allow`
7. the tool has allow rules, but none matched → `argument_not_permitted`
8. otherwise → `tool_not_permitted`

Revocation and expiry are checked again immediately before forwarding (see THREAT_MODEL.md, AT-04).
In addition, the decision service denies with `revocation_state_unavailable` if the revocation file
cannot be read, `audit_unavailable` if an allow cannot be logged, and `evaluation_error` on any
unexpected error.

**Tool visibility.** `tools/list` shows a tool only if it has at least one allow rule and no deny
rule without argument constraints. Visible tools get a short note appended to their description,
e.g. `[AgentTrust: allowed only with path="notes/TODO.md", content=<any>]`, so the model can pick
valid arguments.

## Mandate (version 2) fields added at issuance

```json
{
  "version": 2,
  "mandate_id": "mdt_8eVZPrWOb-QU5xBG",
  "issuer": "local:alice@laptop",
  "issued_at": "2026-12-02T22:51:39Z",
  "not_before": "2026-12-02T22:51:39Z",
  "expires_at": "2026-12-02T23:51:39Z",
  "signature": {"alg": "Ed25519", "key_id": "ed25519:d3c17ca270b04311", "value": "<base64url>"},
  "...": "policy fields"
}
```

- The signature covers `b"agenttrust-mandate-v2\n"` followed by the mandate without `signature`,
  serialized as JSON with sorted keys, no whitespace and UTF-8.
- `key_id` is `ed25519:` plus the first 16 hex characters of SHA-256 over the raw public key.
- Verification uses the `*.pub` keys in `trusted_keys/`.
- Validity: `not_before < expires_at`, window of at most 30 days. `--ttl` accepts `90s`, `15m`,
  `2h`, `1d`.
- `audience` (optional, set with `mandate issue --audience`): the broker instance id the mandate
  is valid on. Brokers only use mandates bound to them and signed by a scoped issuer
  (`issuers.json`, see BROKER_ARCHITECTURE.md).
- `tool_digests` (optional, set with `mandate issue --pin-tools SNAPSHOT`): `{tool: "sha256:<hex>"}`
  for every allowed tool. A tool whose current definition differs is hidden and denied
  (`tool_definition_unverified`); a pinned tool must be listed in the session before it can be called.
- `credential_scope` (optional, written in the policy file): narrows the short-lived credential
  minted for the session (GitHub repositories and permissions, AWS session policy). It can only
  narrow. See [CREDENTIALS.md](CREDENTIALS.md).
- Mandates are immutable. To change a grant, issue a new mandate and revoke the old one.

## Version 1 (deprecated)

`{"version": 1, "mandate_id", "agent_id", "expires_at", "rules": [{"action", "resource", "effect"}]}`
is still evaluated by `agenttrust check --action ... --resource ...`. Version 1 mandates are
unsigned and cannot be used by the proxy.
