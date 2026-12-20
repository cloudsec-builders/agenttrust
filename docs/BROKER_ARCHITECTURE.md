# AgentTrust 0.3.0 — isolated local broker (design)

Status: **B1–B4 and B6 implemented and validated on Linux and macOS; B8 partial; B5, B7 design.** 0.2.1 ships the hardened proxy; this document is the plan for
removing the limitations that a same-user proxy cannot remove. It addresses audit findings AT-01,
AT-02, AT-06, AT-07, AT-08 and AT-09.

![AgentTrust broker architecture](architecture/agenttrust-architecture.png)

Diagram source: [architecture/agenttrust-architecture.drawio](architecture/agenttrust-architecture.drawio).

## 1. Problem

In 0.2.x the proxy, its keys, its credentials, its revocation state and the agent usually all run
as **one OS user**. Anything that user can do, the agent can do through a shell or file tool:

- read downstream credentials (AT-02);
- mint mandates with the issuer key, or trust its own key (AT-02, AT-06);
- rewrite revocation state;
- call the downstream service directly (AT-01).

No amount of checking inside the proxy fixes this. The fix is to move the trusted parts behind an
OS boundary the agent cannot cross, and to make every remaining channel explicit.

## 2. Boundaries validated so far

The design only relies on boundaries that were tested. Scripts are in `tools/boundary-checks/`.

| Boundary | Platform | Result | Evidence |
|---|---|---|---|
| Container with secrets, agent is the same host user with access to the container runtime socket | macOS 15.7 + Colima (Docker 29.5) | **No separation.** `docker exec` read the file secret and the environment secret. A privileged container gave root inside the VM. | `container_same_user.sh` (run 2026-12-03) |
| Separate Linux user: agent reads broker's 0600 key file | Alpine 3.20 (Linux, in VM) | Denied | `linux_user_separation.sh` step 1 |
| Separate Linux user: agent reads broker's `/proc/<pid>/environ` and `/proc/<pid>/mem` | same | Denied | steps 2–3 |
| Unix socket peer credentials (`SO_PEERCRED`) identify the connecting uid/pid | same | Broker saw `uid=1002` (agent) | step 4 |
| Per-user egress filtering (`iptables -m owner --uid-owner`) | same | Agent blocked from the "downstream API", broker not | steps 5a–5c |
| Root in the same namespace | same | **Reads everything** | step 6 |
| macOS peer credentials (`LOCAL_PEERCRED`, `LOCAL_PEERPID`) from Python | macOS 15.7, SIP enabled | uid and pid returned | ad-hoc check, 2026-12-03 |
| macOS dedicated service users (`dscl`), launchd daemons, file and environment isolation | macOS (GitHub `macos-latest` runner, Python 3.15) | Same checks as Linux pass (27/27). The memory check is skipped (no `/proc`). | `broker_isolation.sh`, CI job `broker-isolation-macos` |
| macOS per-user egress filtering (`pf` `user` rules) | macOS | **Not validated** | — |
| macOS Keychain ACLs against a same-user process | macOS | **Not validated. Not relied on.** A same-user process can trigger access prompts, so it is not treated as a boundary. | — |

Consequences for the design:

1. A container is not a boundary against an agent that can reach the container runtime. Docker
   Desktop and Colima sockets are owned by the user, so access to them is equivalent to root in
   the VM.
2. A separate OS user is a boundary, **if the agent cannot become root**. The developer account
   tested here is in the `admin` group. An agent running as that account can escalate whenever
   `sudo` does not ask for a password, or a cached `sudo` ticket is reusable.
3. Network access must be controlled separately from file access.

## 3. Architecture

```text
 agent OS user (e.g. the developer)          broker OS user `_agenttrust`         tools OS user(s)
┌──────────────────────────────┐   unix    ┌──────────────────────────────┐ stdio ┌─────────────────────┐
│ Claude Code / Codex          │  socket   │ agenttrustd                  │ ────▶ │ downstream MCP      │
│   └─ agenttrust connect      │ ────────▶ │  - peer-credential check     │       │ server (per profile)│
│      (stdio MCP shim, no     │ ◀──────── │  - policy + revocation +     │ ◀──── │  credentials only   │
│       secrets, no keys)      │           │    budgets + tool pinning    │       │  here (short-lived) │
└──────────────────────────────┘           │  - decision log              │       └─────────────────────┘
  no read access to broker state           │  - trust store (public keys) │
  no route to downstream network           └──────────────────────────────┘
                                             no issuer private key here
 human issuer: private key outside both users' reach (hardware key, or separate account)
```

### 3.1 Processes and users

- **`agenttrust connect`**: the stdio MCP shim that the agent runtime launches. It holds no state,
  keys or credentials, and connects to the broker socket. Compromising it gains nothing.
- **`agenttrustd`**: the broker, running as a dedicated system user (`_agenttrust` on macOS,
  `agenttrust` on Linux). It owns the state directory (`/var/lib/agenttrust` or
  `/Library/Application Support/AgentTrust`, mode 0700): trust store, mandates, revocations,
  budgets, decision log, server profiles. It runs the 0.2.1 proxy logic unchanged behind the
  socket.
- **Downstream servers** run as a separate tools user per profile (or at least one shared tools
  user), launched by the broker. A compromised downstream server cannot read the broker's state.
  Credentials are injected into that process only.
- **Issuer key**: not on the broker. The broker only needs public keys. Issuance happens where the
  human is. Options, from strongest to most convenient:
  1. a hardware key with user presence (FIDO2/PIV);
  2. a key in a separate OS account;
  3. a passphrase-encrypted key with the passphrase typed at a TTY.

  Option 3 does not resist an agent running as the same user (it can read the encrypted key and
  log keystrokes in some setups), and is documented as such.

### 3.2 Platforms

| | Linux | macOS |
|---|---|---|
| Service | systemd unit, `User=agenttrust`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` | launchd daemon (`/Library/LaunchDaemons`) with `UserName=_agenttrust`, created with `sysadminctl`/`dscl` (admin required) |
| Socket and peer identity | `/run/agenttrust/agent.sock`, group-restricted. `SO_PEERCRED` (validated) | `/var/run/agenttrust/agent.sock`. `LOCAL_PEERCRED` + `LOCAL_PEERPID` (API validated, daemon not yet) |
| Agent egress control | nftables/iptables `meta skuid` / `--uid-owner` (validated) | Agent runtime sandbox (Claude Code `sandbox.network`); `pf` `user` rules to be validated |
| Process introspection by the agent | blocked across users (validated: `/proc`, `ptrace` via `/proc/<pid>/mem`) | task-port access across users requires root (to be validated) |
| Root / sudo | Agent user must not be in `sudo`/`wheel`, or sudo must require a password | Agent user must not be admin without a password prompt; prefer a standard (non-admin) account |

**Recommended deployment:** run the agent runtime under a dedicated, non-admin OS user. With it:
the developer account stays the human issuer, the broker has its own user, and the agent's Bash
cannot read either.

**Fallback:** if the agent must run as the developer's own account, the broker still protects
credentials and broker state (it runs as another user). But the agent shares the developer's
files, so issuer-key protection then depends on option 1 (hardware key).

## 4. Findings

### AT-01 — bypass through alternative capabilities

The broker protects only capabilities whose access requires something the agent does not have:

| Capability class | Protected by the broker? | Condition |
|---|---|---|
| Credential-gated APIs (GitHub, AWS, SaaS) | Yes | Credentials exist only in the tools user's process. The agent's environment, files and keychain hold no copy. Prefer short-lived, scoped credentials minted per mandate (GitHub App installation tokens limited to one repository, AWS STS with a session policy). |
| Local files and processes | Only if OS permissions exclude the agent user | E.g. the protected repository is owned by the tools user and not writable by the agent user. Otherwise the agent's shell can modify it directly. |
| Network services without authentication | Only with egress filtering | Per-user egress rules (Linux, validated) or the agent runtime's network sandbox. |
| Anything reachable through another MCP server or tool the agent has | No | Out of scope. The broker can only report which MCP servers are registered through it. |

`agenttrust doctor` states the security mode (same OS user, or broker). On a broker home it fails if
the home holds an issuer private key, or if an agent is mapped to the home's owner or to root.

Planned, not checked yet:

- the agent user can read the state directory through group or ACL permissions (`doctor` only warns
  when the home's mode is wider than 0700);
- the agent user is admin or has passwordless sudo;
- credentials are present in the agent's environment;
- the downstream server is registered directly in the client.

### AT-02 — secrets and keys versus same-user agents

- The state directory, server credentials and revocation state are owned by the broker user, mode
  0700/0600. This is validated on Linux for files, `/proc/<pid>/environ` and memory.
- No issuer private key on the broker host account (section 3.1).
- Credentials are injected only into the downstream process, and never written to logs or to the
  agent socket.
- Revocation is **append-only** through the socket. Any local user may revoke, since revoking
  only reduces access. No one can un-revoke through the socket. Restoring a mandate means issuing
  a new one.
- Revocation entries carry a monotonic sequence number. The broker refuses to load a state whose
  sequence is lower than the last one it persisted (rollback protection).

### AT-06 — authenticated identity and issuer authorization scope

- **Caller identity** = peer credentials of the socket connection (uid; pid for logging). The
  broker config maps uids to agent identities (`uid 1002 → "claude-code"`). The `--agent`
  string from the client configuration is no longer trusted; it can only *narrow* the identity
  (select one of the identities mapped to that uid).
- Two processes of the same uid cannot be reliably told apart: pid reuse races, and the agent can
  launch its own shim. **Strong per-agent identity therefore requires one OS user per agent.**
  Executable-path checks (`/proc/<pid>/exe`, `proc_pidpath`, macOS code signature) are recorded
  as evidence, not used as authentication.
- **Issuer scope:** each trusted key in the trust store carries constraints that mandates must
  satisfy:

  ```toml
  [issuers."ed25519:d3c1…"]
  principal = "human:alice"
  agents = ["claude-code"]          # subjects it may grant to
  servers = ["github", "demo-fs"]   # server profiles it may grant on
  max_ttl = "8h"
  not_after = "2027-06-30T00:00:00Z"
  ```

  A mandate outside its issuer's scope is invalid even with a good signature.
- **Audience binding:** mandate v3 adds `audience` (the broker instance id, generated at install).
  A mandate copied to another machine that trusts the same key is invalid there.

### AT-07 — downstream server identity and tool-definition integrity

- **Server pinning:** a server profile records the executable path and the SHA-256 of the
  executable or package lock file (or an OCI image digest). The broker verifies the digest before
  every launch and refuses on mismatch. Remote servers (future HTTP transport) are pinned by
  origin and TLS.
- **Tool pinning:** `agenttrust mandate issue --pin-tools` connects to the server and records, for
  each granted tool, `sha256(canonical({name, inputSchema, outputSchema, annotations, description}))`
  in the signed mandate. Then:
  - At `tools/list`, a granted tool whose digest differs is hidden.
  - A call to it is denied with `tool_definition_changed`.
  - This catches "rug pulls", where a tool changes behavior or description after approval.
- **Trusted descriptions:** a mandate may carry issuer-written descriptions that replace the
  server's text in `tools/list`. The model then reads text from the issuer, not from the server.

### AT-08 — server-to-client interactions and prompt injection

- **Default (as in 0.2.1):**
  - no sampling, elicitation or roots;
  - `input_required` is not relayed;
  - client capabilities are hidden.
- **Multi-round-trip support (opt-in per tool rule, `interaction = "elicitation"`):**
  - The broker keeps continuation state itself. The client gets an opaque handle bound to
    `call_id`, mandate, tool, argument digest and expiry, usable once.
  - The server's `requestState` never leaves the broker.
  - On the retry, the broker re-authorizes the original call and validates `inputResponses`
    against the original input requests. Only form-mode elicitation is allowed, and only keys the
    server requested.
  - Sampling stays refused: it lets a server drive the client's model.
- **Prompt injection:**
  - The broker cannot remove it from tool results. It can reduce exposure through trusted
    descriptions (AT-07), dropping server `instructions` by default, and an optional result size
    cap.
  - Deterministic authorization remains the actual control: injected text can only make the agent
    *attempt* calls, and each attempt is checked.

### AT-09 — replay, operation identity, idempotency

- **Operation id:** every forwarded call carries `_meta["dev.agenttrust/operationId"]` (the
  `call_id`), so a cooperating server can deduplicate. It appears in all three log records.
- **Idempotency:** a rule may require an idempotency key (`require_idempotency = true`). The broker
  rejects a second call with the same key and arguments digest within the mandate lifetime, and
  stores keys in its state.
- **Budgets:** `max_calls` per mandate and per rule, with counters persisted atomically before
  forwarding. A crash after the persist and before the forward consumes budget (fail closed).
- **Replay of mandates:**
  - `audience` binding (AT-06);
  - optional one-time mandates (`max_uses = 1`);
  - `issued_at` cutoffs, as already supported by 0.2.1 recovery.
- **Replay of continuations:** one-time handles (AT-08).
- **Clock:** the broker uses the system clock and logs large jumps. A trusted time source is out
  of scope.

## 5. Interfaces and compatibility

- The broker implements the existing `AuthorizationBackend` protocol:
  `authorize_tool_call`, `confirm_forward`, `record_outcome`, `record_event`. The 0.2.1 proxy logic
  runs inside the broker unchanged.
- `agenttrust serve` (same-user mode) stays available for development and is documented as
  non-isolating.
- Mandate format v3 adds `audience`, `tool_digests`, budgets and interaction flags. v2 mandates
  remain valid in same-user mode only.
- A future managed service plugs in behind the same seams: remote issuer, revocation feed and log
  shipping.

## 6. B1: running the broker (implemented)

`agenttrust broker` and `agenttrust connect` implement milestone B1. On Linux:

```bash
sudo python3 -m venv /opt/agenttrust/venv && sudo /opt/agenttrust/venv/bin/pip install .
sudo /opt/agenttrust/venv/bin/agenttrust broker install --agent-user alice-agent --servers github
sudo /opt/agenttrust/venv/bin/agenttrust broker allow --user alice --revoker      # the human issuer
sudo /opt/agenttrust/venv/bin/agenttrust broker add-server github --env GITHUB_TOKEN=... \
  --pin /usr/local/bin/github-mcp-server -- /usr/local/bin/github-mcp-server stdio
# as the agent's user:
claude mcp add --transport stdio agenttrust -- /opt/agenttrust/venv/bin/agenttrust connect --server github
```

`broker install` (Linux, root) creates the `agenttrust` and `agenttrust-tools` users, their key-less
homes, `broker.toml`, and the two hardened systemd units (no privileges or capabilities), then
starts them. `broker add-server` registers a server on both sides: the real command, credentials
and pins on the tools host, and the `connect` shim on the broker. `broker allow` edits the uid
mapping. Prefer short-lived credentials (`server credentials`, see CREDENTIALS.md) over `--env`
tokens.

Validated by `tools/boundary-checks/broker_isolation.sh`, which runs in CI under systemd and was run
locally in a Debian container (plain mode, 2026-12-05). With the broker, a mapped agent user and an
unmapped intruder as three Linux users, all 12 checks passed:

- the agent cannot read the issuer key, the server credentials, the broker's environment or its
  memory;
- it cannot rewrite revocation state, reach the protected workspace, or run its own proxy on the
  broker's state;
- through the broker, an allowed call works and a destructive call is denied;
- identity widening and unmapped users are refused;
- `revoke --all` stops new sessions.

**Limits of B1:**

- Downstream servers still run as the broker user (B2 adds a tools user).
- Issuer key custody and revocation over the socket: done in B3 (section 7).
- macOS: only the same-user path is tested (`LOCAL_PEERCRED`). No launchd deployment is
  validated (B6).

## 7. B3: key custody, issuer scopes, audience, socket revocation (implemented)

The broker home is created key-less (`agenttrust init --no-issuer-key`). A marker prevents a later
`init` from creating a key there. Mandates are issued in the human's own account and handed over
the socket:

```bash
# broker admin: trust the human's public key, limited to a scope
sudo -u agenttrust agenttrust --home /var/lib/agenttrust/home issuer trust alice.pub \
  --principal human:alice --agents claude-code --servers demo-fs --max-ttl 8h
# human (own account, own key):
agenttrust remote info                                   # -> instance_id (the audience)
agenttrust mandate issue policy.json --ttl 2h --audience brk_... --json > m.json
agenttrust remote submit m.json
agenttrust remote revoke <mandate-id>                    # or --all
```

- **Submit:** anyone may submit. The broker stores a mandate only if a trusted key with a scope
  signed it, its issuer, agents, servers, TTL and issuance date fit that scope, and its
  `audience` is this broker's instance id. Mandates are immutable: a different mandate under an
  existing id is refused.
- **Sessions:** a session only uses mandates that pass the same checks. Mandates without scope or
  audience are ignored.
- **Revocation over the socket:** allowed for mapped client uids and `revokers = [...]` in
  `broker.toml`. There is no operation that removes a revocation.
- **Rollback:** every published revocation state carries a strictly increasing `sequence`. A
  process that has read a higher sequence refuses a lower one (e.g. an old copy restored).
  Shortcut: the high-water mark is per process, so a restarted broker accepts the state it finds.

Validated by `tools/boundary-checks/broker_isolation.sh`, which now uses four users (broker,
alice the issuer, agent1, intruder). Run locally in a Debian container on 2026-12-05, all 18
checks passed:

- the broker home holds no private key;
- a scoped, bound mandate is accepted, while out-of-scope and agent self-signed mandates are
  refused;
- the agent cannot add a trusted key or rewrite revocations;
- revocation over the socket works for the issuer and is refused for the intruder;
- a restored old revocation state is refused.

**Remaining limits:**

- Whoever administers the broker user can still change `issuers.json` and the trust store.
  That is the intended authority, not the agent.
- The rollback high-water mark is not persisted (see the shortcut above).
- Downstream servers still run as the broker user (B2).

## 8. B4: tool-definition pinning (implemented)

```bash
agenttrust tools --server demo-fs > tools.json            # serve mode, or:
agenttrust remote tools --server demo-fs > tools.json     # broker mode (revokers / mapped uids only)
agenttrust mandate issue policy.json --pin-tools tools.json [--audience brk_...]
```

The mandate then carries a signed `tool_digests` entry: the SHA-256 of each granted tool's full
definition (name, description, schemas, annotations) as the server listed it. Issuance fails if a
granted tool is missing from the snapshot. In a session:

- a granted tool whose current definition differs is hidden from `tools/list`, and calls to it
  are denied (`tool_definition_unverified`, not forwarded);
- a pinned tool is callable only after this session's `tools/list` showed it unchanged;
- `notifications/tools/list_changed` resets that, so the client must list again.

This catches a server that changes a tool's description, schema or annotations after approval.
It does **not** detect a server whose *behavior* changes while its definition stays identical.

Tested in `tests/test_tool_pinning.py`: the rug pull hides `echo` and denies it while other
tools keep working; a call before listing is denied; `list_changed` requires re-listing. B4 is
not an OS boundary, so it adds no boundary script.

## 9. B2: tools host, credential separation, executable pinning (implemented)

**Design change.** The plan said the broker would launch downstream servers as a tools user. A
non-root process can only do that with `CAP_SETUID`, which also allows `setuid(0)`: a compromised
broker would become nearly root. Instead, a second unprivileged service, `agenttrust host`, runs
as `agenttrust-tools`. It:

- holds the server profiles and their credentials (its own home, 0700);
- accepts connections only from the broker's uid (kernel peer credentials, as in B1);
- launches the requested server with the socket as its stdin/stdout.

The broker's profile for that server is the ordinary shim
(`agenttrust connect --socket /run/agenttrust-tools/tools.sock --server NAME`), so the proxy code
is unchanged. Neither process holds any privilege, and the broker never sees the credentials.

Set up by `agenttrust broker install` and `agenttrust broker add-server` (section 6).

**Executable pinning:** `server add --pin FILE` (repeatable) records the SHA-256 of each file. The
files are checked before every launch, in the host, the broker and `serve`, and any change refuses
the launch. For interpreted servers, pin the script or package files, not just the interpreter.
Pinned files must not be writable by the tools user or the agent; otherwise there is a window
between the check and the launch.

Validated by `tools/boundary-checks/broker_isolation.sh`, now with five users (adds
`agenttrust-tools`). Run locally in a Debian container on 2026-12-05, all 28 checks passed:

- the server credential is only in the tools home;
- neither the broker nor the agent can read it, or the running server's environment;
- the downstream server runs as `agenttrust-tools`;
- the agent cannot bypass the broker by connecting to the tools host;
- the tools user cannot read broker state or add a trusted key;
- a tampered pinned file refuses the launch (confirmed by the host's log, not just by the failed
  session).

## 10. Implementation plan (0.3.0)

| Milestone | Content | Acceptance tests |
|---|---|---|
| B1 Broker core (Linux) — **done** | `agenttrustd` + `agenttrust connect`, Unix socket with `SO_PEERCRED`, uid→agent mapping, 0.2.1 proxy logic behind the socket, systemd unit | Integration tests in a Linux VM with three users: the agent cannot read state, `/proc` or memory; peer uid enforced; the agent cannot spoof another identity |
| B2 Credentials and tools user — **done** (as a separate tools host, see section 9) | Downstream processes as a tools user, credential injection, server executable pinning | The agent cannot read credentials from any file, environment or process; a pinned digest mismatch refuses launch |
| B3 Revocation and issuer scope — **done** | Append-only revocation over the socket, sequence-based rollback protection, issuer scopes, audience binding | Un-revoke impossible through the socket; a rollback is detected; out-of-scope and wrong-audience mandates rejected |
| B4 Tool pinning — **done** (trusted descriptions dropped: pinning already guarantees the approved text) | `--pin-tools`, digest checks, description override | Changed schema or description is hidden and denied |
| B5 Operation identity and budgets | Operation id in `_meta`, idempotency keys, `max_calls` | Duplicate key rejected, budget exhausted, crash consumes budget |
| B6 macOS — **done** (validated on a GitHub macOS runner) | launchd daemon, service user, `LOCAL_PEERCRED`; validation steps M1 (user isolation) and M2 (`pf` user egress) | Same boundary tests as B1 on macOS; claims withheld for anything not validated |
| B7 Optional MRTR | Broker-held continuation state for form-mode elicitation | Forged, replayed and cross-call handles rejected; sampling still refused |
| B8 `doctor` isolation report — **partial** (security mode, agent mapped to the home's owner or root) | Checks from AT-01 | Each condition produces a FAIL with remediation |

Each milestone ships only with its boundary tests passing on the platform it claims.

## 11. What 0.3.0 will still not do

- Protect resources the agent user can reach without the broker (its own files, unauthenticated
  network services, other MCP servers).
- Resist root or an administrator account on the host.
- Make a container a boundary against a user who controls the container runtime.
- Provide tamper-proof audit evidence without shipping the log to storage the host cannot rewrite.
