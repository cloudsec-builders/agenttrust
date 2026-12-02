# Roadmap

These are hypotheses, not commitments. The free/paid line is **individual local use versus
centralized team governance**. Basic security protections are never held back for a paid tier.

## 0.2 — shipped in this release

- Local MCP enforcement proxy (stdio), both MCP lifecycles
- Signed version 2 mandates with argument constraints, expiry, revocation
- Hash-chained decision log, CLI, demo, Claude Code integration (verified headless)

## 0.3 — make enforcement harder to bypass (next)

1. **Separate the trust domain from the agent.** Run `agenttrust serve` in a broker mode: a small
   daemon running as a dedicated OS user owns the home and credentials, and the stdio entry point
   talks to it over a local socket with peer-credential checks. This removes the same-user
   limitations listed in the threat model.
2. **Tool definition pinning**: record a hash of each granted tool's schema and description at
   issuance, and deny calls if the server changes them (rug-pull protection).
3. **Credential brokering for common servers**: mint short-lived, scoped credentials per mandate,
   e.g. GitHub App installation tokens limited to one repository, or AWS STS session policies, so
   the downstream server never holds long-lived secrets.
4. Codex runtime verification, Windows support beyond experimental.
5. Streamable HTTP transport for remote MCP servers.

## 0.4 — policy ergonomics

- Policy templates for popular MCP servers (filesystem, git, GitHub)
- Per-mandate call budgets (`max_calls`) and rate limits
- Human approval for selected rules (`effect: "ask"`) via MCP elicitation
- Encrypted issuer key (passphrase or OS keychain), key rotation

## Future managed service (paid hypothesis)

Built on the `AuthorizationBackend`, trust store, revocation and log interfaces
(see [ARCHITECTURE.md](ARCHITECTURE.md)):

- Organization policies, team permissions, SSO
- Central issuance with approval workflows and distributed human approvals
- Fleet-wide revocation feed
- Central, append-only audit with retention and compliance reporting
- Enterprise IAM integrations, managed API, SLAs, usage-based billing

Before building it: validate adoption of the free tool and willingness to pay.
