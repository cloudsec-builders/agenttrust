# Getting started

## 1. Install

Python 3.11 or newer.

```bash
git clone https://github.com/cloudsec-builders/agenttrust.git
cd agenttrust
python3 -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install .                                            # Intel Mac: pip install --only-binary cryptography .
agenttrust --version
```

AgentTrust is not published on PyPI yet. Install from the repository, or from the signed wheel of the
GitHub release (see the README).

## 2. Run the demo (about 10 seconds)

```bash
agenttrust demo run
```

It uses a temporary AgentTrust home and a synthetic workspace, and deletes both at the end. Use
`--keep` to inspect them afterwards.

## 3. Initialize your own home

```bash
agenttrust init
```

This creates `~/.agenttrust` (or `$AGENTTRUST_HOME`, or `--home DIR`) with permissions 0700:

| Path | Content |
|---|---|
| `config.toml` | issuing principal, downstream server profiles |
| `keys/issuer_ed25519.key` | issuer private key (0600, unencrypted) |
| `trusted_keys/*.pub` | public keys whose mandates the proxy accepts |
| `mandates/*.json` | issued mandates |
| `revocations.json` | revoked mandate ids |
| `audit/decisions.jsonl` | decision log |

**Keep this directory away from agents.** See [THREAT_MODEL.md](THREAT_MODEL.md).

## 4. Register the MCP server you want to protect

```bash
# the synthetic demo server
agenttrust demo setup --workspace ~/agenttrust-demo-workspace

# or any stdio MCP server
agenttrust server add NAME [--env KEY=VALUE ...] [--inherit-env] [--cwd DIR] -- COMMAND ARGS...
```

The downstream process receives a minimal environment (`PATH`, `HOME`, locale, temp directory)
plus the `--env` values. `--inherit-env` passes everything instead.

## 5. Write a policy and issue a mandate

```bash
agenttrust policy example --server NAME --agent claude-code > policy.json
$EDITOR policy.json                 # see POLICY_REFERENCE.md
agenttrust policy validate policy.json
agenttrust mandate issue policy.json --ttl 2h
agenttrust mandate list
agenttrust mandate inspect <mandate-id>
```

Check a single call without an agent:

```bash
agenttrust check --mandate <id> --agent claude-code --server NAME \
  --tool read_file --arguments '{"path": "README.md"}'
echo $?    # 0 allow, 3 deny, 2 invalid input
```

### Writing a policy for a server you do not know yet

```bash
agenttrust tools --server NAME > tools.json                       # what the server offers
agenttrust policy draft --tools tools.json --server NAME > policy.json
```

The draft treats tools by their server annotations:

- **Read-only tools** get an allow rule whose required arguments are `CHANGE_ME`. That matches
  nothing until you edit it, and `mandate issue` refuses the policy while a placeholder remains.
- **Destructive tools** get an explicit deny.
- **Everything else** stays denied.

To learn which calls your agent really needs, use observation mode with a test workspace:

```bash
agenttrust mandate issue policy.json --ttl 1h
agenttrust serve --server NAME --agent claude-code --observe 30m    # in the MCP client config
# ... use the agent normally ...
agenttrust policy suggest --mandate <id> > policy.v2.json           # review, then issue
```

`--observe` (`serve` only, at most 1 hour) forwards calls that were denied *only because the
mandate did not plan them* (`tool_not_permitted`, `argument_not_permitted`):

- each one is announced on stderr and logged with its argument values (redacted when long or
  secret-like);
- explicit denies, invalid paths, expiry, revocation and the protocol checks still apply;
- **it is not an enforcement mode**, so do not use it with real data or credentials.

## 6. Connect an agent

```bash
agenttrust mcp-config --client claude-code --server NAME --agent claude-code
agenttrust mcp-config --client codex --server NAME --agent codex
```

These commands only print configuration. Details: [CLAUDE_CODE.md](CLAUDE_CODE.md),
[CODEX.md](CODEX.md), [MCP_INTEGRATION.md](MCP_INTEGRATION.md).

Without `--mandate`, the proxy uses the newest active mandate for that agent and server when it
starts. After issuing a new mandate, reconnect the MCP server (in Claude Code: `/mcp`).

## 7. Revoke and review

A revocation stops every call of that mandate that has not been forwarded yet, including calls in
running sessions. It does not cancel an operation already running on the downstream server.


```bash
agenttrust revoke <mandate-id> --reason "task done"
agenttrust revoke --all --reason "incident"   # every mandate issued until now
agenttrust log -n 50                     # human-readable
agenttrust log --decision deny --json    # machine-readable
agenttrust log verify                    # check the hash chain
```

## 8. Troubleshooting

```bash
agenttrust doctor
```

`doctor` checks Python, `cryptography`, home and key permissions, config parsing, trust store,
revocation state, the log chain, server commands, and the signature and state of every mandate.

It also states the security mode. After this guide, that line is a warning: with `serve`, AgentTrust
and the agent run as the same OS user, so an agent with a shell can read the issuer key and use tools
without AgentTrust. "Healthy." means the setup works, not that the agent is isolated. For an OS-user
boundary, use [broker mode](BROKER_ARCHITECTURE.md).

| Symptom | Cause / fix |
|---|---|
| MCP server shows as failed in the client | Run the `serve` command from `mcp-config` by hand. Its stderr explains: no active mandate, signature invalid, unknown server profile, agent mismatch. Check `agenttrust log` for `serve_refused`. |
| Every call is denied with `revocation_state_unavailable` | `revocations.json` is missing or corrupt. Restore it from a backup if you can. Otherwise run `agenttrust init` (missing) or `agenttrust init --recover-revocations` (corrupt). Recovery revokes **every mandate issued until now**, in one atomic step, so issue fresh mandates afterwards. |
| Every allowed call is denied with `audit_unavailable` | The decision log cannot be written or its last line is corrupt. `agenttrust log verify` shows where. |
| `argument_not_permitted` for a call you expected to pass | Extra arguments are denied by default. Compare with `agenttrust mandate inspect`, or set `"additional_arguments": "allow"` deliberately. |
| `pip install` tries to compile Rust | No prebuilt `cryptography` wheel for your platform. Use `pip install --only-binary cryptography .`. |
