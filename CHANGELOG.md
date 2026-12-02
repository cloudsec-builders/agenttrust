# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [SemVer](https://semver.org/)
(pre-1.0: minor versions may break compatibility).

## [0.2.0] - unreleased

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
