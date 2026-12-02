# OpenAI Codex compatibility

**Status: documented, not tested.** Codex was not available in the development environment, so no
Codex session has been run against AgentTrust. The protocol behavior that Codex depends on (stdio
MCP, `initialize` handshake, `tools/list`, `tools/call`) is covered by the automated tests with the
official MCP Python SDK. Codex-specific behavior is unverified.

## Configuration

According to the Codex documentation (checked 2026-12-02), Codex reads stdio MCP servers from
`~/.codex/config.toml`, or `.codex/config.toml` in trusted projects:

```bash
agenttrust mcp-config --client codex --server demo-fs --agent codex
```

prints both forms:

```bash
codex mcp add agenttrust -- /abs/path/.venv/bin/python -m agenttrust --home /Users/you/.agenttrust \
  serve --server demo-fs --agent codex
```

```toml
[mcp_servers.agenttrust]
command = "/abs/path/.venv/bin/python"
args = ["-m", "agenttrust", "--home", "/Users/you/.agenttrust", "serve", "--server", "demo-fs", "--agent", "codex"]
```

Use a distinct `--agent` value (e.g. `codex`) and issue mandates for it, so that decisions in the
log show which agent acted.

Codex also documents per-server options such as `startup_timeout_sec`, `tool_timeout_sec`,
`enabled_tools`/`disabled_tools` and tool approval modes. They work alongside AgentTrust:
Codex's own filters and approvals apply first, and AgentTrust enforces the mandate on what
reaches it.

## Limits specific to Codex

- Codex's shell runs under its own sandbox and approval policy. AgentTrust does not control shell
  commands. With `danger-full-access`, or with network access and credentials available to the
  shell, the agent can bypass any MCP-level control.
- Keep the AgentTrust home outside Codex's writable roots and workspace.

## To verify before claiming support

1. `codex mcp list` shows the server as enabled and its tools are limited to the mandate.
2. An allowed call succeeds, a denied call returns the AgentTrust message, and nothing reaches the
   downstream server (`agenttrust log`).
3. `agenttrust revoke` makes the next call fail.
4. Startup time of the proxy stays under Codex's `startup_timeout_sec` (default 10 seconds per the
   documentation).

Contributions with a verified run are welcome (see CONTRIBUTING.md).
