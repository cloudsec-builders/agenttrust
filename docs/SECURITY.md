# Security and threat model

**Not suitable for guarding production AWS or GitHub privileges.**

Assets: cloud resources, repositories, credentials, mandate integrity and logs.
Threats: prompt injection, stolen credentials, malicious developer/agent,
policy forgery, replay, bypass of tool adapter, log modification, TOCTOU,
clock tampering and privilege escalation.

Implemented: fail-closed local exact-match policy decisions, expiry, explicit
deny precedence, minimal append-mode audit and nonzero error exit codes.

Not implemented: authenticated identities, signed mandates and issuer trust,
real policy enforcement, capability-scoped tokens, revocation, tamper-evident
logs, remote approval, credential isolation, trusted clocks, concurrency
safety, policy schema hardening and independent security audit.

Security principles for future versions:
1. Deny by default, require trusted enforcement outside the LLM.
2. Never rely on natural-language instructions as authorization.
3. No stored long-lived AWS/GitHub credentials.
4. Approval for destructive/high-risk actions with binding to exact arguments.
5. Restrict token scope and validity; no hidden ambient bypass capability.
6. Maintain independent test suites and review third-party dependencies.

Security reports: open a private security advisory on the repository or
contact the maintainers through an approved private channel; do not post
credentials or working exploits in public issues.
