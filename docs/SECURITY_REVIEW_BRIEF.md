# Brief for an independent security review

AgentTrust has had automated testing (unit, protocol, property-based fuzzing, OS-boundary scripts on
Linux and macOS) and one AI-assisted audit (findings AT-01 to AT-10, see THREAT_MODEL.md). It has
**not** had an independent human review. This brief tells a reviewer where the risk is and what the
project claims, so time goes to trying to break the claims.

## What it is

AgentTrust is a local authorization layer for AI agents' MCP tool calls. It runs in two modes:

- **Serve mode**: an MCP proxy that the agent runtime launches.
- **Broker mode**: the same proxy behind a Unix socket, with a separate OS user for each role.
  The broker user holds policy and state, the tools user runs the servers and holds their
  credentials, the agent runs as its own user, and the human issuer keeps the signing key in their
  own account.

Calls are allowed only by a signed, time-boxed, revocable mandate. Python 3.11+, one runtime
dependency (`cryptography`), and `boto3` as an option.

## Claims to try to break (priority order)

1. **No forwarding without an allow.** A `tools/call` reaches the downstream server only if the
   mandate allows that tool with those argument values, and every error denies.
   Read `mcp/proxy.py` (`_sanitize_request`, `_authorize`), `service.py` and `policy.py`.
2. **Protocol coverage.** Only the allowlisted MCP surface passes (`docs/MCP_INTEGRATION.md`).
   Try parser differentials, duplicate keys, ids, batches, `_meta`, continuation and task fields,
   result types, server-initiated requests, and protocol versions.
3. **Argument matching.** No value accepted by an allow can name a resource outside it, and no
   variation of a denied value escapes a deny: path canonicalization, Unicode, case, separators,
   type confusion. See `paths.py` and `policy.py`. Property-based tests cover part of this
   (`tests/test_properties.py`).
4. **Identity and isolation (broker mode).** The agent cannot do any of the following:
   - act as another identity;
   - read keys, credentials, broker state or another process's environment;
   - reach the tools host directly;
   - get a self-signed or out-of-scope mandate accepted;
   - un-revoke.

   See `broker.py`, `install.py` and `tools/boundary-checks/broker_isolation.sh`.
5. **Mandate integrity.** Look for signature, canonical form, issuer scope, audience and
   tool-digest bypasses (`signing.py`, `mandate.py`, `issuers.py`).
6. **Revocation.** Timing, atomic recovery, rollback detection (`revocation.py`, THREAT_MODEL.md
   AT-04/AT-05).
7. **Credentials.** Look for:
   - scope widening, or minting without a valid session;
   - token leaks into logs, errors or the agent;
   - revocation at the end of the session.

   See `credentials.py` and `docs/CREDENTIALS.md`.
8. **Decision log.** Check what it detects, and that nothing sensitive is logged (`audit.py`).

## Known limitations (no need to report)

Listed in THREAT_MODEL.md and README:

- capabilities reachable outside the proxy;
- same-user processes in serve mode;
- root or an administrator account;
- containers controlled by the agent's user;
- behavior changes behind an identical tool definition;
- STS credentials outliving the mandate by up to 15 minutes;
- the rollback high-water mark not persisted across broker restarts;
- tail truncation of the log;
- macOS: no systemd-style sandbox and no memory-isolation check.

## How to run everything

```bash
pip install -e ".[dev,interop,aws]"
pytest                                                   # ~300 tests
HYPOTHESIS_PROFILE=deep pytest tests/test_properties.py  # deeper fuzzing
agenttrust demo run
# OS boundaries (root, disposable machine or container):
docker run --rm -i -v "$PWD":/src:ro python:3.12-slim sh -c 'cp -r /src /b && python -m venv /opt/agenttrust/venv \
  && /opt/agenttrust/venv/bin/pip install -q /b && apt-get update -qq && apt-get install -y -qq procps \
  && sh /b/tools/boundary-checks/broker_isolation.sh'
```

CI runs all of this on Linux (Python 3.11–3.14, systemd), on macOS (launchd), and the deep fuzzing
job on every pull request.

## Reporting

Use private GitHub vulnerability reporting (SECURITY.md). Include a reproduction with synthetic
data. A forwarded call without an allow decision, a deny bypass, an identity or isolation bypass,
or a fail-open path are critical.
