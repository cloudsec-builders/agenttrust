# Contributing to AgentTrust

Thanks for helping. AgentTrust is security software, so contributions are reviewed for what they
might *allow* as much as for what they add.

## Workflow

1. Open an issue first for anything beyond a small fix, especially new policy operators, protocol
   handling or integrations.
2. Create a branch and open a focused pull request with tests and documentation.
3. Run locally before pushing:

   ```bash
   pip install -e ".[dev,interop]"
   ruff check src tests && ruff format --check src tests
   pytest
   agenttrust demo run
   ```

4. Update `CHANGELOG.md`, and `docs/THREAT_MODEL.md` if a guarantee or limitation changes.

## Rules

- Every change that can allow something needs negative tests showing what stays denied.
- Keep the decision path deterministic and offline: no language models, no network calls, no
  telemetry.
- Do not add runtime dependencies without discussion. Use `cryptography` for anything
  cryptographic, never a custom implementation.
- Never commit credentials, personal data or real customer identifiers. Tests use synthetic data.
- Integration claims (a new agent runtime, a new MCP server) must state how they were verified.
  Use [docs/TESTING.md](docs/TESTING.md) as the model.

See [CLAUDE.md](CLAUDE.md) for the invariants the code must keep.

Report vulnerabilities privately (see [SECURITY.md](SECURITY.md)), not in public issues.
