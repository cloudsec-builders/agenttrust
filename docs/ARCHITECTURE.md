# Architecture

```text
Developer -> Agent -> [trusted tool adapter, not yet built] -> GitHub/AWS
                         |
                         +-> AgentTrust decision point -> allow / deny
                         |
                         +-> local JSONL journal (optional)
```

Only the policy evaluation and optional local journal are implemented. The
trusted adapter and integration with actual agent runtimes are future work.

The agent must not control the mandate or have alternate credentials that
bypass the adapter. Enforce at the actual tool/API execution boundary. For AWS,
use constrained short-lived credentials and IAM policy enforcement, not an
LLM prompt. For GitHub, use scoped installation tokens and repo restrictions.

No LLM is necessary for evaluation. An LLM could suggest a draft mandate, but
a human must review it and deterministic controls must enforce it.
