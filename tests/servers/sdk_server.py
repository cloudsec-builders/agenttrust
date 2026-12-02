"""Downstream MCP server built with the official MCP Python SDK (interop tests).

Supports both the 2026-07-28 stateless lifecycle and the initialize handshake.
"""

import pathlib
import sys

from mcp.server.mcpserver import MCPServer

ROOT = pathlib.Path(sys.argv[1])
server = MCPServer("sdk-test-server")


@server.tool()
def read_note(name: str) -> str:
    """Read a note."""
    return (ROOT / name).read_text()


@server.tool()
def write_note(name: str, text: str) -> str:
    """Write a note."""
    (ROOT / name).write_text(text)
    return f"wrote {name}"


@server.tool()
def wipe_all() -> str:
    """Delete every note (destructive)."""
    for p in ROOT.iterdir():
        p.unlink()
    return "wiped"


@server.resource("note://{name}")
def note_resource(name: str) -> str:
    """Notes are also exposed as resources, which bypass tool policy."""
    return (ROOT / name).read_text()


if __name__ == "__main__":
    server.run("stdio")
