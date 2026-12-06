# Claude Code integration

Claude Code launches stdio MCP servers and exposes their tools as `mcp__<server>__<tool>`.
AgentTrust registers as one such server and launches the real server behind it.

## Verification status

| What | Status |
|---|---|
| Claude Code 2.1.334 (macOS), headless `claude -p` with `--strict-mcp-config --mcp-config <file>` against `agenttrust serve` + demo server | **Verified manually on 2026-12-02** (see below) |
| `claude mcp add --transport stdio --scope local NAME -- COMMAND ...` syntax | Taken from the official Claude Code MCP documentation. The generated command was not run, so the user's Claude Code configuration stayed unchanged. |
| Interactive sessions, `/mcp` reconnect, project `.mcp.json` approval prompt | Not tested. Behavior as documented by Anthropic. |
| AgentTrust 0.2.1 with Claude Code 2.1.334 (same headless setup) | **Re-verified on 2026-12-03.** Claude Code's requests pass the stricter 0.2.1 field allowlist unchanged: allowed read and write succeeded, the unauthorized write was denied, and the log shows `ALLOW` → `FWD` → `OUT outcome=completed` for each allowed call. |
| Protocol-level behavior (both MCP lifecycles) | Covered by automated tests with the official MCP Python SDK (`tests/test_sdk_interop.py`) |

Observed in the verified run (model `haiku`, built-in tools disabled with `--disallowedTools`):

- `mcp_servers: [{"name": "agenttrust-demo", "status": "connected"}]`, with only
  `list_files`, `read_file` and `write_file` visible (`delete_file` and `delete_directory` hidden).
- `read_file README.md` → allowed. `write_file notes/TODO.md` → allowed, file changed.
- `write_file src/app.py` → `AgentTrust denied this tool call (argument_not_permitted)`, file
  unchanged.
- `read_file .env.synthetic` → `explicit_deny`. `read_file ../../etc/hosts` → `invalid_path`.
- After `agenttrust revoke <id>`, a new session pinned to that mandate got
  `AgentTrust denied this tool call (revoked)`. An unpinned session reported the server as
  `failed` with no tools, because no active mandate was left.
- `agenttrust log` showed every decision, and `agenttrust log verify` passed.

## Setup

```bash
pip install .                              # in a virtualenv
agenttrust demo setup --workspace ~/agenttrust-demo-workspace --agent claude-code
```

Run the `claude mcp add ...` line it prints. It has this form:

```bash
claude mcp add --transport stdio --scope local agenttrust-demo -- \
  /abs/path/.venv/bin/python -m agenttrust --home /Users/you/.agenttrust \
  serve --server demo-fs --agent claude-code
```

The interpreter is an absolute path, so Claude Code does not need your virtualenv on its `PATH`.
Everything after `--` is passed to AgentTrust unchanged.

Alternatives:

- Project scope (`.mcp.json`, shared with the team; Claude Code asks for approval before first
  use): `--scope project`, or paste the JSON from
  `agenttrust mcp-config --client claude-code --server demo-fs --agent claude-code`.
- One-off sessions without changing any configuration:
  `claude --strict-mcp-config --mcp-config ./agenttrust-mcp.json`.

## Recommended hardening

AgentTrust controls only the tools that go through it. In Claude Code:

1. **Do not also register the raw downstream server.** Otherwise the agent can call it directly.
2. **Keep the agent away from `~/.agenttrust`.** Add this to `~/.claude/settings.json` or the
   project's `.claude/settings.json` (`agenttrust mcp-config --client claude-code` prints it with
   your actual home path):

   ```json
   {
     "permissions": { "deny": ["Read(~/.agenttrust/**)", "Edit(~/.agenttrust/**)"] },
     "sandbox": {
       "enabled": true,
       "filesystem": { "denyRead": ["~/.agenttrust"], "denyWrite": ["~/.agenttrust"] }
     }
   }
   ```

   According to the Claude Code documentation:

   - `Read`/`Edit` deny rules apply to the built-in file tools.
   - The sandbox applies to Bash commands; it is available on macOS, Linux and WSL2, not on
     native Windows.
   - MCP servers run outside the sandbox. That is why the proxy can still read its home while
     Bash cannot.

   Without the sandbox, deny rules alone do not stop every shell command from reading a file.
3. **Restrict the agent's other tools** for sensitive work, e.g. `--disallowedTools Bash WebFetch`,
   or deny rules for Bash. Shell and network access are outside AgentTrust's control.
4. To allow the protected tools without prompts: `--allowedTools mcp__agenttrust-demo` or
   `"permissions": {"allow": ["mcp__agenttrust-demo"]}`. AgentTrust still decides each call.

Reproduce the verified headless run:

```bash
agenttrust mcp-config --client json --server demo-fs --agent claude-code --name agenttrust-demo > mcp.json
cd ~/agenttrust-demo-workspace
claude -p "Using only the agenttrust-demo tools: read README.md, write notes/TODO.md, then write src/app.py" \
  --strict-mcp-config --mcp-config ../mcp.json --allowedTools mcp__agenttrust-demo \
  --disallowedTools Bash Edit Write Read Glob Grep WebFetch WebSearch
agenttrust log
```

## What AgentTrust deliberately does not relay (since 0.2.1)

Through the AgentTrust server, Claude Code will not receive:

- elicitation prompts, `roots/list`, sampling requests or tasks from the downstream server;
- results that ask for more input (`input_required`).

Tools that need these features will fail with an AgentTrust message instead of running partially.
This is intentional (fail closed). See [MCP_INTEGRATION.md](MCP_INTEGRATION.md).

## Troubleshooting

| Symptom | Check |
|---|---|
| `✘ Failed to connect` / `status: failed` | Run the exact command from the config by hand: the stderr says why (no active mandate, signature invalid, unknown profile, agent mismatch). `agenttrust log` shows `serve_refused`. |
| Tools missing | Only tools with an allow rule are listed. `agenttrust mandate inspect <id>`. |
| New mandate not picked up | The mandate is chosen when the server starts. Reconnect it (`/mcp`) or restart Claude Code. |
| Every call denied `expired` | Issue a new mandate (`agenttrust mandate issue POLICY --ttl 2h`) and reconnect. |
| Large tool outputs truncated | Claude Code's own MCP output limit (`MAX_MCP_OUTPUT_TOKENS`), unrelated to AgentTrust. |
