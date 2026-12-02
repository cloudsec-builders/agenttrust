# AgentTrust Free — experimental local mandate checker

**Status:** proof of concept, not production security software. By CloudSec Builders.

AgentTrust Free is an offline, deterministic decision point for proposed agent actions.
It accepts a time-limited mandate and returns **allow** or **deny** for an exact
agent/action/resource tuple. The command can log decisions to a local JSONL file.

It does **not** create or restrict AWS/GitHub credentials, isolate an agent,
intercept Claude Code/Codex tool calls automatically, provide cryptographic
mandates, verify agent identities or prevent bypass. An agent with independent
credentials can act without consulting AgentTrust. You must build a trusted
enforcement proxy or credential broker before claiming real enforcement.

## Requirements

Python 3.11+; no third-party packages, cloud account or AI API required.

## Quickstart

From the AgentTrust repository root:

```bash
python3 agenttrust.py check \
  --mandate examples/development-mandate.json \
  --agent my-coding-agent \
  --action github.pr.create \
  --resource cloudsec-builders/demo \
  --audit ./local-audit.jsonl
echo $?
```

Exit codes: **0 allow**, **3 deny**, **2 invalid input / cannot write audit**.
Never interpret any nonzero code as authorization.

Denied example:

```bash
python3 agenttrust.py check \
  --mandate examples/development-mandate.json \
  --agent my-coding-agent \
  --action aws.ec2.terminate \
  --resource arn:aws:ec2:eu-west-1:111122223333:instance/i-example
```

The example expires in 2099 for repeatable demos only. **Real mandates should
expire in minutes or hours.** Never use the example for production authorization.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Model

A mandate contains `version`, `mandate_id`, `agent_id`, `expires_at`
(RFC3339 with timezone), and nonempty `rules`. Every rule defines exact
`action`, exact `resource`, and `effect` = `allow` or `deny`.
No wildcard, substring, regex or partial ARN matching in v0.

Evaluations **deny by default**. Expired mandates, unmatched agents, missing
rules, and explicit deny rules cannot authorize. Explicit deny takes precedence.
This is a simple decision engine, not a fully authenticated authorization service.

## Security model and limitations

- Mandate JSON is **untrusted input**; do not use unverified mandates to
  protect valuable resources. Local admins can modify mandates or logs.
- Command arguments and local audit logs may expose identifiers. Avoid secrets
  in resource identifiers. Restrict local log access and configure retention.
- No rate limits, revocation registry, trusted clock, replay protection,
  issuer signatures, approval workflow or distributed policy synchronization.
- The CLI enforces **nothing by itself**. The calling integration MUST deny
  the action for any nonzero exit, and must not expose another bypass path.
- JSONL audit is not tamper-proof and should not be marketed as audit-grade proof.
- Never grant broad production permissions to an agent based on this prototype.

See [architecture](docs/ARCHITECTURE.md), [integration guide](docs/INTEGRATION.md),
[security considerations](docs/SECURITY.md), and [roadmap](docs/ROADMAP.md).

## License

This experimental directory is MIT licensed; see LICENSE. Other repository
content may have different licensing.
