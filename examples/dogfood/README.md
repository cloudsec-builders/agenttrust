# Dogfooding: how CloudSec Builders governs its own coding agents

CloudSec Builders develops AgentTrust with AI coding agents. **Every action those agents take on
GitHub goes through AgentTrust.** What they do inside their disposable sandbox (editing files,
running tests) is contained by the sandbox, not by AgentTrust. Nothing reaches `main` without a
human review and merge.

- [`github_ops_server.py`](github_ops_server.py): the agents' only GitHub capability. Its five
  tools are: read an issue, create a branch, write a file on a branch, open a **draft** pull request,
  and comment. It has no merge, delete, settings or workflow tool.
- [`cto-policy.json`](cto-policy.json): the mandate template for the coding agent.
  - Branches only under `agent/`.
  - No writes under `.github/` (CI definitions, CODEOWNERS).
  - No writes to the files that govern the agent itself (this folder).
  - Draft pull requests only.

What enforces what:

| Control | Enforced by |
|---|---|
| Which tools, branches, paths and issues an agent may use; expiry; revocation; decision log | AgentTrust (this mandate) |
| The token is short-lived and repository-scoped, and cannot modify workflow files | GitHub (job `GITHUB_TOKEN` without `workflows` permission) |
| Nothing merges into `main` without the founder | GitHub branch protection and CODEOWNERS |
| What the agent does inside its sandbox | The CI runner and OS users (`agenttrust broker install`) |
| Spend | The LLM provider's spend cap, outside the agent's reach |

Tested end to end, offline, by `tests/test_dogfood.py` against a fake GitHub API. Status: building
block of the first internal workflow; the CI job that runs a real agent with it is not in place yet.
