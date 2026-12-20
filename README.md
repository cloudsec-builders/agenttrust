# AgentTrust

**Signed, time-boxed, revocable permissions for AI agent tool calls, enforced by a local MCP proxy.**

By CloudSec Builders. Status: **alpha (0.3.1, [GitHub release](https://github.com/cloudsec-builders/agenttrust/releases/tag/v0.3.1); not on PyPI)**. Free, local, MIT-licensed. No account, no hosted
service, no telemetry, no AI model in the decision path.

AI coding agents (Claude Code, Codex, ...) call tools through the Model Context Protocol (MCP).
Out of the box, an MCP server gives the agent every tool it has, with any arguments, for as long as
it is connected. AgentTrust sits between the agent and that server and answers five questions for
every tool call:

| Question | How AgentTrust answers it |
|---|---|
| Which agent is acting? | The identity is fixed by the developer in the MCP client configuration (`--agent`), never taken from the agent's messages. |
| Who authorized it? | Each mandate is signed with Ed25519 by a local issuer key and names its issuing principal. |
| What exactly may it do? | An allowlist of tools **and argument values** (exact values, exact paths, path prefixes). Everything else is denied. |
| Until when? | Every mandate expires (default 1 hour, maximum 30 days) and can be revoked. Revocation stops calls not yet forwarded; it does not cancel operations already running. |
| Can it be prevented and audited? | Denied calls never reach the MCP server. Each call's decision, forwarding and reported outcome are written to a hash-chained local log (a journal, not tamper-proof evidence). |

```text
Claude Code / Codex ──stdio──▶ agenttrust serve ──stdio──▶ real MCP server
                               │  ├─ signed mandate (verified at start)
                               │  ├─ revocation list (checked before deciding and again before forwarding)
                               │  └─ decision log (decision, forward, outcome; hash-chained)
                               └─ denied calls are answered here and never forwarded
```

## Five-minute demo

Requires Python 3.11+. Nothing is installed outside the virtual environment, and the demo runs in a
temporary directory.

```bash
git clone https://github.com/cloudsec-builders/agenttrust.git
cd agenttrust
python3 -m venv .venv && source .venv/bin/activate
pip install .
agenttrust demo run
```

The demo starts the real proxy in front of a synthetic file server and drives it over MCP like an
agent would. It checks 21 behaviors, including:

```text
[PASS]   2. Read a permitted file (README.md)                         allowed
[PASS]   3. Update the authorized file (notes/TODO.md)                allowed
[PASS]   4. Unauthorized modification (src/app.py)                    denied
[PASS]   5. Destructive operation (delete_directory src)              denied
[PASS]   6. Argument outside scope via traversal (notes/../.env...)   denied
[PASS]   7. Same call after 'agenttrust revoke' (no restart)          denied
[PASS]   9. Mandate with 2s TTL, called again after expiry            denied
[PASS]  8a. Revocation state corrupted -> permitted call              denied
[PASS]  8d. Modified (forged) mandate file                            proxy refuses to start
[PASS]  10. Every decision recorded, chain verifies, no secrets logged
```

> **Intel Mac note:** recent `cryptography` releases ship no x86_64 macOS wheel and try to compile
> Rust. Use `pip install --only-binary cryptography .` to pick the newest prebuilt wheel.

### Alternative: install the v0.3.1 release wheel

AgentTrust is published as a GitHub release, not on PyPI. Download the wheel from the
[v0.3.1 release](https://github.com/cloudsec-builders/agenttrust/releases/tag/v0.3.1), verify it
first, then install it:

```bash
gh release download v0.3.1 --repo cloudsec-builders/agenttrust --pattern '*.whl'
gh attestation verify agenttrust-0.3.1-py3-none-any.whl --repo cloudsec-builders/agenttrust
python3 -m venv .venv && source .venv/bin/activate
pip install ./agenttrust-0.3.1-py3-none-any.whl     # Intel Mac: add --only-binary cryptography
agenttrust demo run
```

Only install the wheel if the verification succeeds (`gh attestation verify` exits 0). The wheel
includes the demo, so `agenttrust demo run` works from any directory.

## Use it with Claude Code

```bash
agenttrust demo setup --workspace ~/agenttrust-demo-workspace
```

This creates a synthetic workspace, a server profile, a signed two-hour mandate, and prints the exact
`claude mcp add ...` command to run. Then ask Claude Code, using the `agenttrust-demo` tools, to read
`README.md`, add a line to `notes/TODO.md`, and change `src/app.py`. The first two work. The third is
refused with a message from AgentTrust, because the mandate does not allow it. The server's delete tools
are not even listed to the agent. If Claude Code offers to use its own file or shell tools instead, say
no: AgentTrust controls only the calls that go through it.

Then run `agenttrust revoke <mandate-id>` and watch the next call fail. `agenttrust log` shows every
decision.

The same flow was run against Claude Code 2.1.334 (headless `claude -p` with `--mcp-config`); see
[docs/CLAUDE_CODE.md](docs/CLAUDE_CODE.md). OpenAI Codex configuration is documented but was
**not** tested: see [docs/CODEX.md](docs/CODEX.md).

## Protect your own MCP server

```bash
agenttrust init
agenttrust server add github -- github-mcp-server stdio
agenttrust server credentials github github-app.json          # short-lived token per session
agenttrust tools --server github > tools.json
agenttrust policy draft --tools tools.json --server github > my-policy.json   # then edit it
agenttrust mandate issue my-policy.json --ttl 2h --pin-tools tools.json
agenttrust mcp-config --client claude-code --server github --agent claude-code
```

- **Short-lived credentials**: instead of a long-lived token, AgentTrust can mint a GitHub App
  installation token (revoked when the session ends) or an AWS STS session (named after the mandate
  in CloudTrail) for each session. A mandate can only narrow its scope. See
  [docs/CREDENTIALS.md](docs/CREDENTIALS.md).
- **Writing policies**:
  - `policy draft` starts from the server's tool list;
  - `serve --observe 30m` (at most 1 hour, never in broker mode) shows which calls your agent really
    makes;
  - `policy suggest` turns them into rules to review.
- **Tool pinning** (`--pin-tools`): a tool whose definition changes after approval is hidden and
  denied.

Main commands: `init`, `doctor`, `policy example|draft|suggest|validate`,
`mandate issue|list|inspect|revoke`, `check`, `server add|credentials|list`, `tools`, `serve`,
`log [verify]`, `mcp-config`, `demo run|setup`, and for isolated mode `broker install|allow|add-server`,
`issuer trust`, `remote info|tools|submit|revoke`.
See [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) and the
[policy reference](docs/POLICY_REFERENCE.md).

## Isolated mode (broker): Linux and macOS

In `serve` mode, AgentTrust runs as your user, so an agent that also has a shell can read its state.
**Broker mode** moves everything trusted behind an OS-user boundary:

| OS user | Role | Holds |
|---|---|---|
| `agenttrust` | broker: enforces mandates | policies, mandates, revocations, decision log; **no private key, no server credentials** |
| `agenttrust-tools` | tools host: runs the MCP servers | the servers' credentials |
| you | issuer | the key that signs mandates, in your own account |
| the agent | calls tools | nothing: a `connect` relay with no keys or state |

The agent's identity comes from the kernel (the peer uid of its socket connection), never from the
agent itself.

```bash
sudo /opt/agenttrust/venv/bin/agenttrust broker install --agent-user AGENT_USER --servers github
sudo /opt/agenttrust/venv/bin/agenttrust broker add-server github -- /usr/local/bin/github-mcp-server stdio
# as the agent's user:
claude mcp add --transport stdio agenttrust -- /opt/agenttrust/venv/bin/agenttrust connect --server github
```

A four- to five-user acceptance script checks this boundary in CI on every change, under systemd
on Linux and launchd on macOS. See [docs/BROKER_ARCHITECTURE.md](docs/BROKER_ARCHITECTURE.md).

![AgentTrust broker architecture: agent, broker and tools host as three OS users](docs/architecture/agenttrust-architecture.png)

Source: [docs/architecture/agenttrust-architecture.drawio](docs/architecture/agenttrust-architecture.drawio), editable in draw.io (diagrams.net).

## What AgentTrust guarantees, and what it does not

> **AgentTrust does not protect capabilities reachable outside its MCP enforcement boundary.**
> Shells, other MCP servers, direct network or API access, and any credential the agent can read are
> outside it.

**Guaranteed, for tool calls that go through `agenttrust serve` (each item has regression tests):**

- A call is forwarded only if a valid, signed, unexpired, unrevoked mandate for the configured agent
  and server contains an allow rule whose argument constraints all match, and no deny rule matches.
- Only `name`, `arguments` and an allowlist of `_meta` keys are forwarded. Multi-round-trip
  continuations (`inputResponses`, `requestState`), task augmentation (`task`) and unknown fields
  are rejected before reaching the server. Results that ask for more input or start a task are
  not relayed. The supported surface is listed in [docs/MCP_INTEGRATION.md](docs/MCP_INTEGRATION.md).
- Every other outcome is a denial or an error. This includes malformed input, unsupported
  protocol versions, unreadable or missing revocation state, an unwritable decision log, and a
  crashed downstream server.
- Revocation and expiry are checked before the decision and again immediately before forwarding.
  A revocation stops every call not yet forwarded. **Operations already forwarded are not
  cancelled.** Their results are relayed and logged as having finished after the revocation.
- Recovering lost or corrupt revocation state never re-enables a revoked mandate. Every mandate
  issued before the recovery is revoked, in one atomic step.
- Non-tool MCP features and server-initiated requests (resources, prompts, completions, tasks,
  sampling, elicitation, roots) are refused.
- No language model takes part in any decision.

**Not guaranteed (read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)):**

- **AgentTrust only controls what passes through it.** An agent that also has a shell, other MCP
  servers, its own credentials or network access can act without AgentTrust. Claude Code's Bash,
  Edit and WebFetch tools, for example, are not controlled by AgentTrust.
- **The AgentTrust home directory (`~/.agenttrust`) is trusted.** A process running as your OS user
  that can write there can reset revocations, trust its own key or read downstream credentials.
  Keep agents away from it (Claude Code sandbox and deny rules: see
  [docs/CLAUDE_CODE.md](docs/CLAUDE_CODE.md)), or run the agent as another OS user or in a
  container.
- **The downstream server must confine itself.** AgentTrust checks argument *values*. It cannot see
  the server's file system, so it cannot resolve symlinks. It also cannot know what a tool really
  does with an allowed argument.
- **The decision log is not tamper-proof.** The hash chain detects naive edits, not an attacker
  who rewrites the whole file.
- The identity is the one you configure for each MCP client entry. AgentTrust does not
  authenticate the agent process cryptographically.
- AgentTrust has not had an independent security audit. Do not use it as the only control for
  production cloud privileges.

## Documentation

[Getting started](docs/GETTING_STARTED.md) ·
[Architecture](docs/ARCHITECTURE.md) ·
[Threat model](docs/THREAT_MODEL.md) ·
[Broker (isolated mode)](docs/BROKER_ARCHITECTURE.md) ·
[Short-lived credentials](docs/CREDENTIALS.md) ·
[Policy reference](docs/POLICY_REFERENCE.md) ·
[MCP integration](docs/MCP_INTEGRATION.md) ·
[Claude Code](docs/CLAUDE_CODE.md) ·
[Codex](docs/CODEX.md) ·
[Testing](docs/TESTING.md) ·
[Roadmap](docs/ROADMAP.md) ·
[Product strategy](docs/PRODUCT_STRATEGY.md) ·
[Changelog](CHANGELOG.md) ·
[Security policy](SECURITY.md) ·
[Security review brief](docs/SECURITY_REVIEW_BRIEF.md) ·
[Contributing](CONTRIBUTING.md)

## Version 1 compatibility

The 0.1.0 checker still works: `agenttrust check --mandate examples/development-mandate.json --agent
my-coding-agent --action github.pr.create --resource cloudsec-builders/demo` (exit 0 allow, 3 deny,
2 invalid). The root-level `agenttrust.py` script was removed; see [CHANGELOG.md](CHANGELOG.md).

## License

MIT. See [LICENSE](LICENSE).
