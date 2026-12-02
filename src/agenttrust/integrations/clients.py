"""Configuration snippets for MCP clients (Claude Code, OpenAI Codex, generic).

These helpers only *print* configuration. They never edit a client's
configuration files on their own.
"""

from __future__ import annotations

import json
import shlex
import sys
from typing import Any

from ..config import Home


def serve_argv(home: Home, server: str, agent: str, mandate: str | None = None, python: str | None = None) -> list[str]:
    """Absolute command line that launches the protected MCP server.

    The interpreter is referenced by absolute path so the client does not
    depend on a virtualenv being on its PATH.
    """
    argv = [
        python or sys.executable,
        "-m",
        "agenttrust",
        "--home",
        str(home.root),
        "serve",
        "--server",
        server,
        "--agent",
        agent,
    ]
    if mandate:
        argv += ["--mandate", mandate]
    return argv


def claude_code_add_command(name: str, argv: list[str], scope: str = "local") -> str:
    return shlex.join(["claude", "mcp", "add", "--transport", "stdio", "--scope", scope, name, "--", *argv])


def mcp_json(name: str, argv: list[str]) -> dict[str, Any]:
    """``.mcp.json`` / ``--mcp-config`` document (Claude Code and other clients)."""
    return {"mcpServers": {name: {"type": "stdio", "command": argv[0], "args": argv[1:]}}}


def codex_add_command(name: str, argv: list[str]) -> str:
    return shlex.join(["codex", "mcp", "add", name, "--", *argv])


def codex_toml(name: str, argv: list[str]) -> str:
    def s(v: str) -> str:
        return json.dumps(v, ensure_ascii=False)

    return "\n".join(
        [
            f"[mcp_servers.{name}]",
            f"command = {s(argv[0])}",
            "args = [" + ", ".join(s(a) for a in argv[1:]) + "]",
            "",
        ]
    )


def claude_code_hardening(home: Home) -> dict[str, Any]:
    """Suggested Claude Code settings that keep the agent away from AgentTrust state.

    Rule syntax follows the Claude Code permissions and sandbox documentation.
    These settings narrow the bypass surface; they are not a substitute for
    running the agent as a different OS user.
    """
    root = str(home.root)
    deny = [f"Read(/{root}/**)", f"Edit(/{root}/**)"]
    return {
        "permissions": {"deny": deny},
        "sandbox": {
            "enabled": True,
            "filesystem": {"denyRead": [root], "denyWrite": [root]},
        },
    }
