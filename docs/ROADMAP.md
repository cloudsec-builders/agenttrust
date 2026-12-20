# Roadmap

These are hypotheses, not commitments. The free/paid line is **individual local use versus
centralized team governance**. Basic security protections are never held back for a paid tier.

## 0.2 — shipped

- Local MCP enforcement proxy (stdio), both MCP lifecycles
- Signed version 2 mandates with argument constraints, expiry, revocation
- Hash-chained decision log, CLI, demo, Claude Code integration (verified headless)

## 0.2.1 — security hardening (merged)

- Fail-closed MCP coverage: field allowlists, no multi-round-trip or task continuation, no
  server-initiated requests except `ping`, protocol version validation (AT-03)
- Specified and tested revocation timing, re-check before forwarding (AT-04)
- Atomic, conservative revocation recovery and `revoke --all` (AT-05)
- Authorization / forward / outcome log model and minimized agent-facing messages (AT-10)

## 0.3 — isolated local broker (released 2026-12-06; latest: 0.3.1, 2026-12-20): B1–B4 and B6 done; B8 partial; B5, B7 open

Design: [BROKER_ARCHITECTURE.md](BROKER_ARCHITECTURE.md). Milestones:

1. B1 broker core on Linux: separate OS user, Unix socket with `SO_PEERCRED`, uid-to-agent mapping
2. B2 downstream servers as a tools user, credential injection, server executable pinning
3. B3 append-only revocation with rollback protection, issuer scopes, audience-bound mandates
4. B4 tool-definition pinning and trusted descriptions (AT-07)
5. B5 operation ids, idempotency keys, call budgets (AT-09)
6. B6 macOS launchd broker, after validating user isolation and egress control there
7. B7 optional broker-held multi-round-trip support for form elicitation (AT-08)
8. B8 `doctor` isolation report (AT-01)

Done since: short-lived credentials per session (GitHub App tokens, AWS STS with session policies,
see CREDENTIALS.md). Next: Codex runtime
verification, Streamable HTTP transport.

## 0.4 — policy ergonomics

- Policy templates for popular MCP servers (filesystem, git, GitHub)
- Rate limits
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
