# Security policy

## Status

AgentTrust 0.2.0 is **alpha** software and has not had an independent security audit. Do not make
it the only control protecting production cloud or source-control privileges.

## What AgentTrust enforces

For MCP tool calls that pass through `agenttrust serve`, a call is forwarded only if a valid,
signed, unexpired and unrevoked mandate for the configured agent and server explicitly allows that
tool with those argument values. Every error results in a denial. Details and limits:
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## What it does not enforce

- Actions outside the proxy: shell commands, other MCP servers, direct API calls, credentials the
  agent holds itself.
- Protection against processes running as the same OS user that can access the AgentTrust home
  directory.
- Tamper-proof audit evidence. The decision log is hash-chained but rewritable by its owner.

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x | yes |
| 0.1.x | no (upgrade; the version 1 checker remains available in 0.2) |

## Reporting a vulnerability

Use GitHub's private vulnerability reporting
(**Security → Report a vulnerability** on https://github.com/cloudsec-builders/agenttrust).
Please include the version, configuration, and a minimal reproduction using synthetic data. Do not
open public issues for vulnerabilities, and never include real credentials.

We aim to acknowledge reports within 5 business days. Fixes that do not risk regressions are
released as soon as they are verified.

Bypasses of the proxy boundary (a tool call forwarded without an allow decision), signature
verification issues and fail-open behaviors are the highest priority.
