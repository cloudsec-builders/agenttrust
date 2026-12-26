# Dogfooding: how CloudSec Builders governs its own coding agents

CloudSec Builders develops AgentTrust with AI coding agents. **Every action those agents take on
GitHub goes through AgentTrust.** What they do inside their disposable sandbox (editing files,
running tests) is contained by the sandbox, not by AgentTrust. Nothing reaches `main` without a
human review and merge.

- [`github_ops_server.py`](github_ops_server.py): the agents' only GitHub capability. Its six
  tools are: read an issue, read a pull request and its diff, create a branch, write a file on a
  branch, open a **draft** pull request, and comment. It has no merge, approve, delete, settings or
  workflow tool. An agent sees only the tools its mandate allows.
- [`cto-policy.json`](cto-policy.json): the mandate template for the coding agent.
  - Branches only under `agent/`.
  - No writes under `.github/` (CI definitions, CODEOWNERS).
  - No writes to the files that govern the agent itself (this folder).
  - Draft pull requests only.
- [`ciso-policy.json`](ciso-policy.json): the mandate template for the reviewing agent. It may read
  one pull request and comment on it, nothing else. The run fills in the number; a template left
  unfilled allows nothing.
What enforces what:

| Control | Enforced by |
|---|---|
| Which tools, branches, paths and issues an agent may use; expiry; revocation; decision log | AgentTrust (this mandate) |
| The token is short-lived and repository-scoped, and cannot modify workflow files | GitHub (job `GITHUB_TOKEN` without `workflows` permission) |
| Nothing merges into `main` without the founder | GitHub branch protection and CODEOWNERS |
| What the agent does inside its sandbox | The CI runner and OS users (`agenttrust broker install`) |
| Spend | The LLM provider's spend cap, outside the agent's reach |

Tested end to end, offline:

- `tests/test_dogfood.py` runs through the proxy against a fake GitHub API.
- `tools/agent-run/run_offline.sh` (CI job `agent-harness`, under systemd) runs the full workflow:
  - it installs the broker and tools host on a fresh runner, and the agent gets its own OS user;
  - a separate `issuer` OS user, created on the runner for this run, generates its own key, signs
    the task mandate and submits it to the broker. Live runs do the same: the founder does not sign
    the mandate. His authority is the approval of the run (`agent-llm` environment) and the policy
    templates on `main`, which change only through his review (CODEOWNERS);
  - a scripted agent makes the calls a real agent would make;
  - the job checks that only the mandate's three writes reached GitHub (branch, file, draft PR), all
    with the job token, and that every decision, allowed or denied, is in the verified decision log.

Status:

- **Live runs** use the same script and mandates with real GitHub and Claude Code, started by the
  founder, who approves each run (`agent-llm` environment). `main` requires the founder's review.
  - `.github/workflows/agent-cto.yml`: implements an issue and opens a draft pull request.
  - `.github/workflows/agent-ciso.yml`: reviews a pull request and posts one advisory comment. It
    reads `main`, never a checkout of the pull request's code. After a clean CTO run, `agent-cto.yml`
    starts it on the agent's draft PR; that run also waits for the founder's approval.
  - In both, the agent holds no credential: the LLM key stays with a local proxy, the GitHub token
    with the tools host.
  - The task mandate is signed on the runner by a key generated for the run (see above), so the
    signature shows that this run issued it, not who approved it.
  - The full decision log lives on the ephemeral runner and is deleted with it. The job log keeps
    its last 40 entries (allowed, denied, forwarded, outcome), the job summary the allowed and denied
    ones, and the `agent-report-*` artifact the counts, denial reasons and log verification result,
    for the repository's log and artifact retention period.
