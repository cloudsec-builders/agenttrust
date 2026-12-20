# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [SemVer](https://semver.org/)
(pre-1.0: minor versions may break compatibility).

## [Unreleased]

### Fixed
- README and `agenttrust demo setup`: the suggested prompt now ends with a change to `src/app.py`, which
  AgentTrust visibly refuses. It used to ask for a deletion, but the delete tools are hidden from the
  agent, so it had nothing to call and no refusal to show.
- Dogfooding: the agent's branch now starts from the commit it read (`BASE_SHA`), not from the current
  `main`. `write_file` sends whole files, so a run that waited days for approval could silently undo
  what `main` had gained since (seen on #65). Without `BASE_SHA`, no branch is created.

## [0.3.1] - 2026-12-20

Fixes found by installing the 0.3.0 release wheel in a clean environment, and a clearer `doctor`. No
change to what is allowed or denied, to mandates, policies or the decision log. The "Dogfooding"
entries are repository tooling and are not part of the wheel.

### Added
- `agenttrust doctor` states the security mode. In a `serve` home it warns that any process running as
  the same OS user can read the issuer key and use tools without AgentTrust (the exit code is
  unchanged). In a broker home it reports the agent mappings and fails if the home holds an issuer
  private key, or if an agent is mapped to the home's owner or to root.
- **Dogfooding (live agent run):**
  - `.github/workflows/agent-cto.yml`: founder-triggered live run of Claude Code as the CTO agent.
    Its only route to GitHub is `github-ops` through AgentTrust, under the task mandate
    `examples/dogfood/cto-policy.json`. The LLM key lives in the `agent-llm` environment, so every
    run waits for the founder's approval. After a clean run, a separate job with only
    `actions: write` dispatches `test.yml` on the agent's branch, so CI checks show on its PR
    (PRs opened with the job token trigger no `pull_request` workflow).
  - `.github/workflows/agent-ciso.yml`: founder-triggered advisory review of one pull request by
    Claude Code as the CISO agent. Under `examples/dogfood/ciso-policy.json` it may only read that
    pull request and comment on it; the template allows nothing until the run fills in the number.
    It reads `main`, never a checkout of the pull request's code, and its token cannot write code.
  - `github-ops` (`examples/dogfood/github_ops_server.py`): new read-only tool `get_pull_request`
    (title, body and diff, marked untrusted).
  - `tools/agent-run/llm_key_proxy.py`: local proxy run as the tools user that holds the LLM API
    key, so the agent holds none. The agent talks to it with a placeholder key. It forwards only
    `/v1/messages*` and `/v1/models*`, drops client credential headers, and logs method, path and
    status only. The key is read from a 0400 file, never from a command line.
  - `tools/agent-run/key_leak_check.py`: post-run backstop. It scans the agent's branch, the PRs
    from it and issue and pull request conversation comments posted since the run started (not
    review or commit comments) for the LLM key (plain or base64), removes any hit, and exits 1 on
    a hit or an API error. Without a branch (the CISO agent), only those comments are scanned.
  - Per-run report: `tools/agent-run/run_offline.sh` writes `/tmp/agent-report.json` (allowed and
    denied counts, denial reasons, reported outcomes, log verification, failed checks; for Claude
    Code runs, turns, cost, duration and token counts). It holds no tool arguments, results or agent
    text, and is not written if it would contain the job token or the LLM key. The agent workflows
    and the offline CI job upload it as an artifact, even when the run fails.
  - Weekly report: `tools/agent-run/weekly_report.py` lists the agent workflow runs of the last
    days and totals their report artifacts (runs, failed runs and checks, allowed and denied calls,
    denial reasons, Claude Code's cost estimate). A run without a readable report is listed as
    such. Report content is validated as untrusted; the token is never sent to the artifact
    storage redirect; an API error fails the report. `.github/workflows/agent-weekly-report.yml`
    runs it on Mondays and on demand with a read-only token (`actions: read`, `contents: read`),
    no secret and no LLM, and uploads the JSON summary.
  - CTO -> CISO: after a clean CTO run, the `ci` job of `agent-cto.yml` also starts
    `agent-ciso.yml` (from `main`) on the agent's draft PR. The PR is looked up by owner-qualified
    head branch, so a fork's branch of the same name never matches, and must be the single open
    draft PR by `github-actions[bot]`; otherwise no review starts. The job gains
    `pull-requests: read` only. The CISO run still waits for the founder's approval.

### Fixed
- `agenttrust doctor` no longer fails on every broker and tools host home because of the missing
  issuer key: those homes are key-less by design.
- A `broker.toml` whose `clients` is not a list of tables (for example `[clients]` instead of
  `[[clients]]`) is reported as a configuration error instead of a traceback. The broker refused to
  start before and still does.
- Proxy messages that refuse an unsupported MCP feature no longer say "AgentTrust 0.2.1": that version was
  hardcoded and wrong in 0.3.0.
- `tools/agent-run/run_offline.sh`: user switches now run in a clean environment (`env -i`), so
  `runuser` no longer passes root's variables (such as `GITHUB_TOKEN` and the LLM key) to the
  service users.
- `agenttrust demo run`: check 9 (expiry) no longer fails on slow machines. Its test mandate is
  issued before the proxy starts, and a start slower than the 2-second TTL (stored to the second,
  so 1 to 2 s of validity) made the first call expire too. The check now waits for the mandate's
  actual expiry instead of a fixed 2.2 s, and retries with a 5 s, then 15 s TTL if the proxy was
  not ready in time. What it checks is unchanged: one call allowed before expiry, an `expired`
  denial after. Its "observed" line now shows the first call's real result instead of always
  "allowed". Seen with the 0.3.0 wheel on an Intel Mac with Python 3.15: 20/21 checks, twice.
- README: the release wheel section no longer says the demo needs a clone (the wheel includes it)
  and gives the Intel Mac `--only-binary cryptography` option, without which `pip` tries to build
  `cryptography` from source and fails there.

## [0.3.0] - 2026-12-06

### Added
- **Broker mode (0.3.0 milestone B1, Linux):**
  - `agenttrust broker` serves the 0.2.1 proxy on a Unix socket. It runs as a dedicated OS user
    that owns the AgentTrust home.
  - `agenttrust connect` is the stdio shim for MCP clients. It holds no keys or state.
  - Agent identity comes from the kernel (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS),
    mapped in `broker.toml`. A client can only select among the identities mapped to its uid.
  - Hardened systemd units, generated by `agenttrust broker install`.
  - `tools/boundary-checks/broker_isolation.sh`: three-user acceptance test, run in CI under
    systemd.
- **Key custody, issuer scopes, audience, socket revocation (0.3.0 milestone B3):**
  - `init --no-issuer-key` creates a key-less broker home.
  - `issuer trust` adds a public key with a scope (principal, agents, servers, max TTL,
    not-after).
  - `mandate issue --audience` binds a mandate to one broker instance.
  - `remote info|submit|revoke` are one-shot operations over the socket. Revocation is
    append-only and restricted to mapped uids and `revokers`.
  - Revocation state gets a strictly increasing `sequence`; a rollback seen by a running
    process is refused.
- **Tool-definition pinning (0.3.0 milestone B4):**
  - `agenttrust tools` and `agenttrust remote tools` snapshot a server's tool definitions.
  - `mandate issue --pin-tools` signs their SHA-256 into `tool_digests`.
  - A tool whose definition changed is hidden and denied, and pinned tools must be listed before
    they can be called.

- **Tools host (0.3.0 milestone B2):**
  - `agenttrust host` runs downstream servers as a separate unprivileged user, holds their
    credentials, and accepts only the broker's uid. The broker reaches it with
    `agenttrust connect`.
  - `server add --pin FILE` checks SHA-256 hashes before every launch.

- **One-command broker setup (Linux, root):** `broker install` creates users, key-less homes, the uid
  mapping and the systemd units, then starts them. `broker add-server` registers a server on the tools
  host and the broker at once, and `broker allow` edits the mapping. The acceptance script now uses
  these commands. The static `packaging/systemd` files are removed; the units are generated with the
  real install path.

- **Short-lived downstream credentials:**
  - `agenttrust server credentials NAME SPEC` makes the launcher mint a credential per session:
    a GitHub App installation token, revoked at session end, or AWS STS `AssumeRole` named after
    the mandate for CloudTrail.
  - A signed mandate `credential_scope` can only narrow it.
  - Minting failure refuses the session.
  - `boto3` is optional (`agenttrust[aws]`).

- **Policy authoring:**
  - `policy draft --tools SNAPSHOT` drafts a policy from server annotations (read-only → allow with
    `CHANGE_ME` placeholders, destructive → deny). `mandate issue` refuses placeholders.
  - `serve --observe DURATION` (max 1 h) forwards calls denied only because they were not planned,
    and logs them.
  - `policy suggest --mandate ID` turns observed calls into allow rules to review.

- **macOS broker (milestone B6):** `broker install` creates hidden service users with `dscl` and
  two launchd daemons under `/Library/AgentTrust`. Validated on a GitHub macOS runner by the same
  acceptance script (27 checks pass; the `/proc` memory check does not apply). launchd has no
  sandbox comparable to systemd's, so on macOS the boundary is the separate users only.

- **Assurance:**
  - Property-based fuzzing (Hypothesis) of strict JSON, JSON-RPC framing, path canonicalization,
    allow/deny consistency, policy evaluation and protocol sanitization. A deep profile runs in the
    CI `fuzz` job.
  - GitHub Actions pinned by commit SHA, with Dependabot for actions and pip.
  - Release workflow: on a `vX.Y.Z` tag it builds, writes a CycloneDX SBOM, signs with Sigstore,
    attests build provenance and creates a **draft** release (no PyPI).
  - `docs/SECURITY_REVIEW_BRIEF.md` for an independent reviewer.

- **Dogfooding (internal agent workflow):**
  - `examples/dogfood/` contains the `github-ops` MCP server (five operations, no merge) and the
    coding agent's mandate.
  - `tools/agent-run/run_offline.sh` and the CI job `agent-harness` run the whole workflow offline:
    broker, tools host, an issuer-signed task mandate, a scripted agent and a fake GitHub.

### Fixed
- Path canonicalization was not idempotent: `./~` and `./C:x` normalized to a home or drive path
  that is itself rejected. Found by the new property-based fuzzing; not a bypass (the forwarded
  value stayed relative), now rejected up front.
- `agenttrust server add NAME --env K=V -- CMD` treated `--env` (and any option after the name)
  as the command, because of `argparse.REMAINDER`. This affected the README example since 0.2.0.

### Changed
- Brokers only use mandates that carry their `audience` and are signed by a scoped issuer.
  Mandates issued for B1 must be re-issued.
- Mandates may carry an optional signed `audience` field. Older AgentTrust versions reject such
  mandates (fail closed).

## [0.2.1] - security hardening (not released separately; shipped in 0.3.0)

Addresses findings AT-03, AT-04, AT-05 and AT-10 of the Codex security audit, partially AT-08,
and documents the rest (see docs/THREAT_MODEL.md and docs/BROKER_ARCHITECTURE.md).
**0.2.1 does not protect capabilities reachable outside its MCP enforcement boundary.**

### Security
- **AT-03, MCP authorization coverage:**
  - Every relayed request is rebuilt from a per-method field allowlist.
  - `tools/call` accepts only `name`, `arguments` (must be an object) and `_meta`.
    `inputResponses`, `requestState`, `task` and unknown fields are rejected with `-32602`
    before authorization and never forwarded.
  - `_meta` is reduced to standard keys. Client capabilities are replaced by `{}`.
  - Results with `resultType` other than `complete` (`input_required`, `task`) are not relayed.
  - Server-initiated requests other than `ping` (`roots/list`, `elicitation/create`, sampling)
    are refused.
  - Protocol versions are validated: handshake 2024-11-05 to 2025-11-25, stateless 2026-07-28,
    `-32022` otherwise.
  - Tools requiring tasks are hidden.
- **AT-04, revocation timing:**
  - Revocation and expiry are re-checked immediately before forwarding.
  - The effect at each stage of a call is specified and tested. Already-forwarded operations are
    explicitly *not* cancelled.
- **AT-05, revocation recovery:**
  - Recovery publishes one complete replacement state atomically, under the lock, with a
    directory fsync. It never publishes an intermediate empty state.
  - The new `revoked_issued_before` cutoff revokes every mandate issued before recovery,
    including mandates whose files were deleted but which are still held by a running proxy.
  - A brand-new home is the only case that gets an empty state.
  - Interrupted recovery stays fail-closed and can be re-run.
- **AT-10, audit accuracy:**
  - Each call is now logged as `authorization`, `forward` (forwarded/aborted) and `outcome`
    (`completed`, `tool_error`, `protocol_error`, `input_required_rejected`, `task_rejected`,
    `invalid_result`, `cancel_requested`, `unknown`), correlated by `call_id`.
  - An allow is no longer presented as execution.
  - Agent-facing denial messages are fixed templates without internal details.
  - Result contents are never logged.

### Added
- `agenttrust revoke --all`: revoke every mandate issued until now.
- `agenttrust init --recover-revocations`: rebuild a corrupt revocation state conservatively. The
  corrupt file is kept as a backup.
- `docs/BROKER_ARCHITECTURE.md`: 0.3.0 isolated-broker design for AT-01, AT-02, AT-06 to AT-09.
- `tools/boundary-checks/`: scripts that reproduce the OS and container boundary experiments.
- Regression tests: `test_mcp_coverage.py`, `test_revocation_timing.py`,
  `test_revocation_recovery.py`, `test_audit_model.py`.

### Changed (behavior visible to integrators)
- `subscriptions/listen` and `notifications/roots/list_changed` are no longer relayed.
- Server `roots/list` and `elicitation/create` requests are no longer relayed to the client.
- The downstream server receives empty client capabilities.
- Requests other than `initialize`/`ping` are refused until a supported protocol version is
  negotiated (or carried in `_meta`).
- Decision log: the per-call event `tool_call` is replaced by `authorization`, `forward` and
  `outcome`. `agenttrust log` shows them as `ALLOW`/`DENY`, `FWD`/`ABORT` and `OUT`.
- `revocations.json` is written in format version 2. **0.2.0 cannot read it and denies every
  call**, which is intentional (fail closed). Upgrade running proxies together with the CLI.
- Denial texts shown to the agent no longer include internal details such as file paths, parser
  errors or mandate ids. Those remain in the local log.

## [0.2.0] - 2026-12-02

### Added
- **MCP enforcement proxy** (`agenttrust serve`): a stdio proxy between an MCP client and a downstream
  MCP server. It authorizes every `tools/call` before forwarding, filters `tools/list`, refuses
  non-tool methods (resources, prompts, completions, tasks) and server sampling requests, and
  fails closed on any error. Supports both the `initialize` handshake (protocol versions up to
  2025-11-25) and the stateless 2026-07-28 lifecycle (`server/discover`).
- **Mandate format version 2**: issuing principal, subject agent (plus optional session binding),
  purpose, server binding, `not_before`/`expires_at` (30-day maximum), tool rules with argument
  constraints (`equals`, `one_of`, `path_equals`, `path_one_of`, `path_under`, `any`), and explicit
  denies. Unknown fields, floats and wildcards are rejected.
- **Ed25519 mandate signatures** using `cryptography` (pyca), with a local issuer key and a trust
  store of public keys.
- **Revocation** (`agenttrust revoke`), checked on every call by running proxies.
- **Hash-chained decision log** with `agenttrust log` and `agenttrust log verify`. Raw arguments
  are never logged; values that look like credentials are redacted.
- CLI commands: `init`, `doctor`, `policy example|validate`, `mandate issue|list|inspect|revoke`,
  `check` (v2), `server add|list`, `serve`, `log`, `mcp-config` (Claude Code, Codex, JSON),
  `demo run`, `demo setup`.
- Synthetic demo MCP server (`agenttrust.demo.fs_server`) and a scripted end-to-end demo.
- Test suite: unit, decision, negative security, proxy protocol, CLI, end-to-end, and interop
  tests against the official MCP Python SDK. CI on Python 3.11 to 3.14 (Linux), macOS, and Windows
  (experimental), plus ruff.
- Documentation: getting started, architecture, threat model, policy reference, MCP integration,
  Claude Code, Codex, testing, roadmap.

### Changed
- The project is now an installable package (`pip install .`, `agenttrust` command,
  `python -m agenttrust`) with a `src/` layout. Python 3.11+.
- `cryptography` is now a runtime dependency (only the v2 features import it).

### Breaking
- **The root-level `agenttrust.py` script was removed.** It shadowed the `agenttrust` package when
  Python ran from the repository root. Use `agenttrust check ...` or `python -m agenttrust check ...`
  instead of `python3 agenttrust.py check ...`. Arguments, output and exit codes of the version 1
  `check` (`--action`/`--resource`) are unchanged.
- `import agenttrust` now resolves to the package. The version 1 functions (`decide`, `validate`,
  `parse_time`, `append_audit`, `PolicyError`) are still exported.

## [0.1.0]
- Local deterministic evaluator for version 1 mandates: exact agent/action/resource matching, expiry,
  default deny, explicit deny precedence, optional JSONL decision journal.
