"""Interoperability with the official MCP Python SDK (optional: pip install mcp).

Covers both lifecycles through the proxy:
* SDK client (auto: server/discover, 2026-07-28) -> proxy -> SDK server
* SDK client (legacy initialize)                 -> proxy -> SDK server
* SDK client (auto, falls back to initialize)    -> proxy -> stdlib demo server
"""

import sys

import pytest

from conftest import SERVERS, subprocess_env

pytest.importorskip("mcp")
anyio = pytest.importorskip("anyio")

from mcp.client.client import Client  # noqa: E402
from mcp.client.stdio import StdioServerParameters  # noqa: E402

from agenttrust.demo.scenario import create_workspace, register_demo_server  # noqa: E402
from agenttrust.integrations.clients import serve_argv  # noqa: E402
from agenttrust.ops import example_policy, issue_mandate  # noqa: E402


@pytest.fixture
def sdk_home(home, tmp_path):
    notes = tmp_path / "notes"
    notes.mkdir()
    (notes / "a.txt").write_text("hello")
    (notes / "b.txt").write_text("private")
    home.add_server("sdk", sys.executable, [str(SERVERS / "sdk_server.py"), str(notes)], inherit_env=True)
    ws = tmp_path / "ws"
    ws.mkdir()
    create_workspace(ws)
    register_demo_server(home, ws)
    return home, notes, ws


def _params(home, server, agent, mandate_id):
    argv = serve_argv(home, server, agent, mandate_id)
    return StdioServerParameters(command=argv[0], args=argv[1:], env=subprocess_env())


@pytest.mark.parametrize("mode,era", [("auto", "modern"), ("legacy", "legacy")])
def test_sdk_server(sdk_home, mode, era):
    home, notes, _ = sdk_home
    policy = {
        "subject": {"agent": "a"},
        "server": "sdk",
        "purpose": "interop",
        "rules": [
            {"effect": "allow", "tool": "read_note", "arguments": {"name": {"equals": "a.txt"}}},
            {"effect": "deny", "tool": "wipe_all"},
        ],
    }
    signed, _ = issue_mandate(home, policy)

    async def scenario():
        async with Client(_params(home, "sdk", "a", signed["mandate_id"]), mode=mode) as c:
            negotiated = "modern" if c.session.discover_result is not None else "legacy"
            assert negotiated == era
            tools = await c.list_tools()
            assert [t.name for t in tools.tools] == ["read_note"]
            ok = await c.call_tool("read_note", {"name": "a.txt"})
            assert not ok.is_error and ok.content[0].text == "hello"
            denied = await c.call_tool("read_note", {"name": "b.txt"})
            assert denied.is_error and "argument_not_permitted" in denied.content[0].text
            wipe = await c.call_tool("wipe_all", {})
            assert wipe.is_error and "explicit_deny" in wipe.content[0].text
            with pytest.raises(Exception, match="not available through the AgentTrust proxy"):
                await c.read_resource("note://b.txt")

    anyio.run(scenario)
    assert sorted(p.name for p in notes.iterdir()) == ["a.txt", "b.txt"]


def test_sdk_client_with_demo_server_falls_back_to_initialize(sdk_home):
    home, _, ws = sdk_home
    signed, _ = issue_mandate(home, example_policy("a", "demo-fs"))

    async def scenario():
        async with Client(_params(home, "demo-fs", "a", signed["mandate_id"]), mode="auto") as c:
            assert c.session.discover_result is None
            names = sorted(t.name for t in (await c.list_tools()).tools)
            assert names == ["list_files", "read_file", "write_file"]
            ok = await c.call_tool("write_file", {"path": "notes/TODO.md", "content": "sdk"})
            assert not ok.is_error
            denied = await c.call_tool("delete_directory", {"path": "src"})
            assert denied.is_error

    anyio.run(scenario)
    assert (ws / "notes" / "TODO.md").read_text() == "sdk"
    assert (ws / "src").is_dir()
