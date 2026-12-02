# Security Policy

**AgentTrust Free is experimental, not production-grade security software.**

The CLI provides deterministic decisions only; it does not intercept agent
tool calls, authenticate agent identities, issue scoped credentials, or prevent
an agent with separate credentials from bypassing the evaluator.

Do not rely on this release to protect AWS or GitHub production privileges.

Report security vulnerabilities privately through GitHub's private security
reporting mechanism where enabled. See [Threat model](docs/SECURITY.md).
