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

## Supported MCP surface (since 0.2.1)

AgentTrust relays a validated subset of MCP. Anything not listed here is refused. Every relayed
message is rebuilt from the allowlisted fields below, so unknown fields are never forwarded.

**Protocol versions**

| Lifecycle | Versions | Notes |
|---|---|---|
| Handshake (`initialize`) | 2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25 | The version negotiated by the server must be in this list, or the session is refused. Requests other than `initialize`/`ping` are refused until a version is negotiated. |
| Stateless (`server/discover`, per-request `_meta`) | 2026-07-28 | Requests carrying another `io.modelcontextprotocol/protocolVersion` get `-32022` with `{"supported": ["2026-07-28"], ...}`. `server/discover` results are filtered to this version. |

Interoperability is tested with the official MCP Python SDK 2.3.0 in both lifecycles.

**Client → server**

| Message | Fields forwarded (besides `_meta`) | Behavior |
|---|---|---|
| `initialize` | `protocolVersion`, `capabilities` (replaced by `{}`), `clientInfo` | Server capabilities in the result reduced to `tools`, `logging` |
| `server/discover` | — | Result: capabilities reduced, `supportedVersions` filtered |
| `ping` | — | relayed |
| `tools/list` | `cursor` | Result filtered to granted tools (tools requiring tasks are hidden). Descriptions annotated with the allowed arguments. |
| `tools/call` | `name`, `arguments` (object) | Authorized, re-checked, then forwarded. **Any other field is rejected with `-32602`**, including `inputResponses`, `requestState` and `task`. |
| `logging/setLevel` | `level` | relayed |
| `notifications/initialized` | — | relayed |
| `notifications/cancelled` | `requestId`, `reason` | relayed and recorded as `cancel_requested` |
| `notifications/progress` | `progressToken`, `progress`, `total`, `message` | relayed |
| everything else (`resources/*`, `prompts/*`, `completion/*`, `tasks/*`, `subscriptions/listen`, `notifications/roots/list_changed`, ...) | — | requests get `-32601`; notifications dropped |

`_meta` keeps only `progressToken`, `io.modelcontextprotocol/protocolVersion`,
`io.modelcontextprotocol/clientCapabilities` (replaced by `{}`), `io.modelcontextprotocol/clientInfo`
and `io.modelcontextprotocol/logLevel`.

**Server → client**

| Message | Behavior |
|---|---|
| Response to a forwarded request, `resultType` absent or `complete` | relayed (after filtering for `initialize`, `server/discover`, `tools/list`) |
| Response with `resultType: "input_required"` | not relayed. `tools/call` gets an `isError` result; the input requests and `requestState` are dropped. |
| Response with `resultType: "task"` or any other value | not relayed. `tools/call` gets an `isError` result saying the operation may still run downstream. |
| `ping` request | relayed |
| `roots/list`, `elicitation/create`, `sampling/createMessage`, any other request | answered with `-32601` by the proxy |
| `notifications/tools/list_changed`, `progress`, `message`, `cancelled` | relayed |
| other notifications | dropped |
| responses to requests the proxy did not forward | dropped |

**Transport and lifecycle**

| Situation | Behavior |
|---|---|
| Batches, invalid JSON, duplicate keys, invalid ids, duplicate in-flight ids, lines > 16 MiB | refused with a JSON-RPC error, not relayed |
| Downstream exits | pending requests get `-32603`, pending calls are recorded with outcome `unknown`, the proxy exits with status 1 |
| Client closes stdin, or SIGTERM | downstream stdin closed, process terminated if needed, pending calls recorded as `unknown`; exit 0 |

Not supported (since 0.2.1, by design, fail closed): multi-round-trip tool calls, task-augmented
execution, elicitation, sampling, roots, resources, prompts, completions, subscriptions, and
Streamable HTTP transport.

## Writing a downstream server for AgentTrust

- Give arguments that identify resources simple types and stable names (`path`, `repo`, `branch`),
  so they can be constrained exactly.
- Use workspace-relative POSIX paths, and confine the server to its root (refuse `..`, absolute paths
  and symlinks). AgentTrust validates values but cannot see your file system.
- Avoid catch-all tools (`run_command`, `execute_sql`). A mandate can only constrain what the
  arguments express.
- Keep credentials in the server profile (`--env`), not in the agent's environment.
