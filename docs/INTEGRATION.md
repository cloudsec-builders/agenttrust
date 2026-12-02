# Usage and integration guide

## 1. Create a mandate

Copy `examples/development-mandate.json` and set your agent ID, exact
resource IDs and an expiry in the near future. Use the narrowest actions.

## 2. Check before an action

```bash
python3 agenttrust.py check --mandate ./mandate.json \
  --agent my-coding-agent --action github.pr.create \
  --resource cloudsec-builders/demo --audit ./local-audit.jsonl
```

Allow **only if the process exits with 0**. Any other status is denial.
The JSON output is informational; do not treat free-form stdout as a token.

## 3. Integrate with a trusted tool adapter

The adapter should authenticate the caller, derive agent identity from a trusted
source (not an agent-controlled argument), canonicalize the real target ID,
check the mandate, and reject on timeout, crash or malformed output. It should
be the *only* route to the capability. Never let the agent edit policy files
or directly access the cloud credentials. These guarantees are not implemented
by this repository yet.

## 4. Safely test

Use fake accounts, synthetic repositories and dry-run actions. Compare allowed
and denied decisions and inspect local-audit.jsonl. Do not use production access.

## 5. Production gaps

See SECURITY.md and ROADMAP.md. This software is only a proof of concept.
