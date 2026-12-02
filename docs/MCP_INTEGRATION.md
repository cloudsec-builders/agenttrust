# MCP integration

`agenttrust serve` is a stdio MCP server from the client's point of view and a stdio MCP client from
the downstream server's point of view. Any MCP client that can launch a stdio server can use it.

```bash
agenttrust [--home DIR] serve --server PROFILE --agent AGENT_ID [--mandate ID_OR_FILE] [--session ID]
```

- `--server`: a profile from `config.toml` (command, args, env, cwd of the real server).
- `--agent`: the identity this client entry represents. Write one entry per agent.
- `--mandate`: pin a mandate. Without it, the newest active, valid, signed mandate for this
  agent and server is used.
- The proxy exits with status 1 and an explanation on stderr if it cannot start: no or invalid
  mandate, agent or server mismatch, unknown profile, downstream command not found.
- Logs go to stderr (`[agenttrust] ...`, `[downstream] ...`). Stdout carries only MCP messages.

Generic `mcpServers` JSON:

```bash
agenttrust mcp-config --client json --server PROFILE --agent AGENT_ID
```

## Protocol behavior

| Message | Behavior |
|---|---|
| `initialize`, `notifications/initialized`, `ping`, `server/discover` | relayed. Server capabilities reduced to `tools`, `logging`. Client `sampling` capability removed. |
| `tools/list` | relayed. Result filtered to granted tools, descriptions annotated with the allowed arguments. |
| `tools/call` | authorized first. Allowed calls are relayed unchanged. Denied calls get `{"isError": true, "content": [{"type": "text", "text": "AgentTrust denied this tool call (<reason>): ..."}]}`. |
| `logging/setLevel`, `subscriptions/listen`, `notifications/cancelled`, `notifications/progress`, `notifications/roots/list_changed` | relayed |
| `resources/*`, `prompts/*`, `completion/*`, `tasks/*`, anything else | JSON-RPC error `-32601`, not relayed |
| Server → client `ping`, `roots/list`, `elicitation/create` | relayed |
| Server → client `sampling/createMessage` and other requests | answered with `-32601` by the proxy |
| Server notifications other than tools list changed, progress, message, cancelled | dropped |
| Responses from the server to requests the proxy did not forward | dropped |
| Batches, invalid JSON, duplicate keys, invalid ids, duplicate in-flight ids, lines > 16 MiB | refused with a JSON-RPC error, not relayed |
| Downstream exits | pending requests get `-32603`; the proxy exits with status 1 |
| Client closes stdin, or SIGTERM | downstream stdin closed, process terminated if needed; exit 0 |

Tested protocol versions: the handshake-era versions offered by the official Python SDK 2.3.0
(`2025-11-25` and earlier) and the stateless `2026-07-28` lifecycle.

## Writing a downstream server for AgentTrust

- Give arguments that identify resources simple types and stable names (`path`, `repo`, `branch`),
  so they can be constrained exactly.
- Use workspace-relative POSIX paths, and confine the server to its root (refuse `..`, absolute paths
  and symlinks). AgentTrust validates values but cannot see your file system.
- Avoid catch-all tools (`run_command`, `execute_sql`). A mandate can only constrain what the
  arguments express.
- Keep credentials in the server profile (`--env`), not in the agent's environment.
