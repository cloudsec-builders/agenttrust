# Product strategy

Direction for AgentTrust, checked against the code on `main` (0.3.0). Hypotheses, not commitments.
Where this document and the code disagree, the code and [THREAT_MODEL.md](THREAT_MODEL.md) win.

## Vision

Delegating an action to an AI agent should be as routine as adding login or payments to an app:
define the agent's boundaries, prove its authority, watch what it does, revoke it in one step.
AgentTrust aims to be independent, open infrastructure for that, starting with coding and
operations agents.

## One-sentence promise

**Give AI agents narrowly scoped, temporary permissions to real tools and services without handing
them unrestricted credentials.**

## Initial users

1. Developers running coding agents (Claude Code, Codex) against GitHub and AWS from their machine.
2. Teams running coding agents unattended in CI, where today the agent usually inherits the job's
   credentials.
3. Later: security and platform teams rolling agents out to many developers, who need central
   policy, audit and revocation (the likely buyer, see below).

Not now: consumer agents, payments, non-developer industries.

## Core problem

An MCP server or a CLI credential gives an agent every tool and every argument for as long as it
runs. Prompt injection, a wrong plan or a compromised tool turns that into real damage. Existing
controls are coarse (a token's scopes, a sandbox's filesystem rules) and say nothing about which
tool call, with which arguments, was authorized by whom, until when.

## What AgentTrust does differently

- **Deterministic decisions** from a signed, expiring mandate. No AI model, network or telemetry in
  the decision path.
- **Argument-level allowlists** (exact values, normalized paths), default deny.
- **Credentials stay out of the agent's reach** in broker mode: a separate OS user holds them, and
  GitHub and AWS credentials can be short-lived and narrowed to the mandate.
- **Revocation and a hash-chained decision log** for every call: authorized, forwarded, outcome.
- **Local and open**: useful without any account or hosted service.

## Current capabilities (0.3.0) and limits

| Capability | Status |
|---|---|
| MCP enforcement proxy (stdio), signed mandates, revocation, decision log | Released, tested |
| Isolated broker (Linux, macOS), kernel-based agent identity, tools host holding credentials | Released, tested on GitHub runners |
| Tool-definition pinning, issuer scopes, audience-bound mandates | Released, tested |
| Short-lived GitHub App tokens and AWS STS credentials | Released, tested without real cloud resources |
| Policy draft / observe / suggest, one-command install | Released |
| Claude Code integration | Verified (headless); used by our own CI agent |
| Codex integration | Documented, **not tested** |
| Streamable HTTP MCP servers | Not supported |

What it cannot protect is listed in [THREAT_MODEL.md](THREAT_MODEL.md). In short: harmful actions
inside the granted scope; anything the agent does outside the proxy (its own shell and files) unless
an OS-level boundary stops it; and, in local mode, other processes of the same user.

**Two modes, stated plainly:**

- **Local mode** (`agenttrust serve`): minutes to set up, good for trying it and for policy writing.
  Not an isolation boundary against a hostile agent running as the same user.
- **Isolated mode** (`agenttrust broker install`): separate OS users, credentials out of reach.
  Needs root once. This is the mode that supports the security claims.

## Roadmap through the product lens

Each open item is tagged A security, B developer experience and adoption, C platform extensibility,
D future enterprise value.

| Item (source: ROADMAP.md) | Tag | Recommendation |
|---|---|---|
| Agent runs that hold no LLM key: a local proxy injects it (from our own CI agent) | A, B | **Next.** Closes the last secret an agent still holds in our CI runs. |
| B8 `doctor` isolation report | A, B | **Next.** Tells a new user which mode they are really in and what is exposed. |
| Codex runtime verification | B | **Next.** Cheap; Codex is one of the two first agents. |
| Policy templates (filesystem, git, GitHub) | B | **Next.** Removes the hardest step of first use. |
| Encrypted issuer key, key rotation | A | Keep in 0.4. |
| B5 operation ids, idempotency keys, call budgets | A | Keep; budgets also matter to CI users. |
| Rate limits | A, B | Keep in 0.4. |
| Streamable HTTP transport | B, C | After the above, when users bring remote MCP servers. |
| Human approval (`effect: "ask"`) | B, D | After demand is shown; also a natural team feature. |
| B7 broker-held multi-round-trip elicitation | A | Postpone: complex, no user has asked. |
| Python / TypeScript SDKs, framework adapters, decision API | C | Not now. The `AuthorizationBackend` interface keeps the engine reusable; no rewrite needed later. |
| Managed control plane | D | Not before the adoption targets below are met. |

New items, all B: a five-minute path to a first denied call on the user's own setup; clearer error
messages on the first-run path; a short "what this protects / what it does not" page linked from the
README.

## Open source and paid boundary

The free edition stays complete for one developer or one machine, isolation included. Security
protections are never held back for a paid tier.

Paid hypotheses, all about operating delegation across an organization: central policies, SSO,
shared approval workflows, an inventory of agents, central audit and compliance exports, fleet-wide
revocation, a managed decision API, support and guarantees. None is built yet.

## Adoption validation

Experimental targets for the next quarter, not evidence of demand:

| Signal | Target | How it is measured, without telemetry |
|---|---|---|
| External developers try it | 20 | Release downloads, issues and discussions by people outside the project |
| Complete setup unaided | 10 | Voluntary "I set it up" reports (issue or discussion template) |
| Still using it after two weeks | 5 | Voluntary follow-up from the same people |
| Organizations asking for central governance | 3 | Written requests or conversations |

Any telemetry, if ever added, is opt-in. No product-market-fit claim without these signals.

## Cost discipline

Local-first, no hosted service, GitHub Actions within free limits, minimal runtime dependencies,
no LLM in authorization. No paid service without the maintainers' explicit approval.

## Risks and unknowns

- **Commoditization**: cloud providers and agent platforms ship their own MCP gateways and
  permission layers. Differentiation must come from independence, argument-level mandates,
  credential separation and cross-vendor audit.
- **Setup friction**: isolated mode needs root and separate users; developers may stop at local
  mode, which promises less.
- **Who pays is unproven**: individual developers rarely pay; team governance is a hypothesis.
- **Protocol churn**: MCP changes quickly; unsupported features are refused, which is safe but can
  break integrations.
- **Scope of protection is easy to overstate**: the proxy governs tool calls, not everything an
  agent does. Every claim must point to a test.
