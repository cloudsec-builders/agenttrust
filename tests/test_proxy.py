"""MCP proxy integration tests over real stdio processes.

Client <-> `agenttrust serve` <-> recorder server. The recorder logs every
message it receives, so these tests assert what did *not* reach downstream.
"""

import json
import time

from agenttrust.mcp.client import is_denied, result_text
from agenttrust.ops import revoke
from conftest import received, recorder_policy


def calls_received(log):
    return [m for m in received(log) if m.get("method") == "tools/call"]


def test_allowed_call_is_forwarded_and_denied_call_is_not(proxy, recorder):
    c = proxy()
    c.initialize()
    ok = c.call_tool("echo", {"msg": "hi"})
    assert not is_denied(ok) and json.loads(result_text(ok)) == {"msg": "hi"}
    bad = c.call_tool("echo", {"msg": "rm -rf /"})
    assert is_denied(bad) and "argument_not_permitted" in result_text(bad)
    hidden = c.call_tool("hidden_admin", {})
    assert is_denied(hidden) and "tool_not_permitted" in result_text(hidden)
    forwarded = calls_received(recorder)
    assert [m["params"]["name"] for m in forwarded] == ["echo"]
    assert forwarded[0]["params"]["arguments"] == {"msg": "hi"}


def test_tools_list_filtered_and_annotated(proxy):
    c = proxy()
    c.initialize()
    tools = {t["name"]: t for t in c.list_tools()}
    assert set(tools) == {
        "echo",
        "env_dump",
        "ask_sampling",
        "ask_roots",
        "ask_elicitation",
        "unsolicited",
        "crash",
        "slow",
        "wait_gate",
        "need_input",
        "make_task",
    }  # task_only is hidden (requires tasks), hidden_admin is not granted
    assert "hidden_admin" not in tools
    assert '[AgentTrust: allowed only with msg in ["hi","hello"]]' in tools["echo"]["description"]


def test_server_capabilities_reduced_to_tools(proxy):
    c = proxy()
    info = c.initialize()
    assert set(info["capabilities"]) <= {"tools", "logging"}


def test_non_tool_methods_refused_and_not_forwarded(proxy, recorder):
    c = proxy()
    c.initialize()
    for method in (
        "resources/list",
        "resources/read",
        "prompts/get",
        "completion/complete",
        "tasks/get",
        "admin/grant",
    ):
        r = c.request(method, {"uri": "file:///etc/passwd"})
        assert r["error"]["code"] == -32601, method
    methods = {m.get("method") for m in received(recorder)}
    assert not methods & {
        "resources/list",
        "resources/read",
        "prompts/get",
        "completion/complete",
        "tasks/get",
        "admin/grant",
    }


def test_malformed_traffic_is_rejected_not_forwarded(proxy, recorder):
    c = proxy()
    c.initialize()
    raw = c.proc.stdin
    # Duplicate keys: the downstream parser might pick a different "path" than the proxy.
    raw.write(
        b'{"jsonrpc":"2.0","id":90,"method":"tools/call","params":{"name":"echo",'
        b'"arguments":{"msg":"hi","msg":"evil"}}}\n'
    )
    # Batch of calls.
    raw.write(b'[{"jsonrpc":"2.0","id":91,"method":"tools/call","params":{"name":"echo","arguments":{"msg":"hi"}}}]\n')
    # Not JSON at all.
    raw.write(b"this is not json\n")
    # tools/call as a notification (no id): must be dropped.
    raw.write(b'{"jsonrpc":"2.0","method":"tools/call","params":{"name":"echo","arguments":{"msg":"hi"}}}\n')
    # Invalid id types.
    raw.write(b'{"jsonrpc":"2.0","id":{"x":1},"method":"tools/call","params":{"name":"echo"}}\n')
    raw.write(b'{"jsonrpc":"2.0","id":true,"method":"tools/call","params":{"name":"echo"}}\n')
    # Missing name.
    raw.write(b'{"jsonrpc":"2.0","id":92,"method":"tools/call","params":{"arguments":{}}}\n')
    raw.flush()
    resp = c.request("ping", {})
    assert "result" in resp or "error" in resp
    time.sleep(0.3)
    assert calls_received(recorder) == []


def test_duplicate_inflight_id_rejected(proxy, recorder):
    import queue

    c = proxy()
    c.initialize()
    q = queue.Queue()
    c._responses["dup"] = q
    msg = {"jsonrpc": "2.0", "id": "dup", "method": "tools/call", "params": {"name": "slow", "arguments": {}}}
    c.send_raw(msg)
    c.send_raw(msg)  # same id while the first is still in flight downstream
    first, second = q.get(timeout=10), q.get(timeout=10)
    assert first["error"]["code"] == -32600 and "duplicate" in first["error"]["message"]
    assert result_text(second) == "slow done"
    assert len(calls_received(recorder)) == 1


def test_sampling_blocked_and_capability_stripped(proxy, recorder):
    c = proxy()
    c.initialize()
    init = next(m for m in received(recorder) if m.get("method") == "initialize")
    assert init["params"]["capabilities"] == {}
    r = c.call_tool("ask_sampling", {})
    reply = json.loads(result_text(r))
    assert reply["error"]["code"] == -32601 and "blocked" in reply["error"]["message"]


def test_unsolicited_server_messages_dropped(proxy):
    c = proxy()
    c.initialize()
    r = c.call_tool("unsolicited", {})
    assert result_text(r) == "done"
    time.sleep(0.2)
    assert not any(n.get("method") == "notifications/resources/updated" for n in c.notifications)


def test_client_identity_claims_are_not_trusted(proxy, recorder):
    # The MCP client calls itself "admin" and passes identity-looking fields: no effect.
    c = proxy(agent="claude-code")
    c.request(
        "initialize",
        {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "admin", "version": "1"}},
    )
    r = c.request(
        "tools/call",
        {
            "name": "hidden_admin",
            "arguments": {},
            "_meta": {"agent": "admin", "io.modelcontextprotocol/clientInfo": {"name": "root"}},
        },
    )
    assert is_denied(r)
    assert calls_received(recorder) == []


def test_revocation_applies_to_running_session(proxy, home):
    c = proxy()
    c.initialize()
    assert not is_denied(c.call_tool("echo", {"msg": "hi"}))
    mandate_id = c.argv[c.argv.index("--mandate") + 1]
    revoke(home, mandate_id, "test")
    r = c.call_tool("echo", {"msg": "hi"})
    assert is_denied(r) and "revoked" in result_text(r)


def test_expiry_applies_to_running_session(proxy):
    c = proxy(ttl="2s")
    c.initialize()
    time.sleep(2.2)
    r = c.call_tool("echo", {"msg": "hi"})
    assert is_denied(r) and "expired" in result_text(r)


def test_downstream_crash_returns_error_and_closes(proxy):
    c = proxy()
    c.initialize()
    r = c.call_tool("crash", {})
    assert "error" in r
    assert c.proc.wait(timeout=10) == 1


def test_downstream_env_is_minimal(proxy):
    c = proxy(env={"AWS_SECRET_ACCESS_KEY": "agent-env-secret", "GITHUB_TOKEN": "agent-env-token"})
    c.initialize()
    names = json.loads(result_text(c.call_tool("env_dump", {})))
    assert "AWS_SECRET_ACCESS_KEY" not in names and "GITHUB_TOKEN" not in names
    assert "PATH" in names


def test_wrong_agent_or_server_refuses_to_start(proxy, home):
    c = proxy(agent="intruder")
    assert c.proc.wait(timeout=10) == 1
    assert any("refusing to start" in line for line in c.stderr_lines)


def test_unsigned_mandate_refuses_to_start(proxy, home):
    from agenttrust.ops import issue_mandate

    signed, path = issue_mandate(home, recorder_policy())
    doc = json.loads(path.read_text())
    del doc["signature"]
    path.write_text(json.dumps(doc))
    c = proxy(mandate_id=signed["mandate_id"])
    assert c.proc.wait(timeout=10) == 1
    assert any("not signed" in line for line in c.stderr_lines)


def test_no_active_mandate_refuses_to_start(home, recorder):
    from agenttrust.integrations.clients import serve_argv
    from agenttrust.mcp.client import StdioMcpClient
    from conftest import subprocess_env

    c = StdioMcpClient(serve_argv(home, "rec", "claude-code"), env=subprocess_env())
    c.start()
    assert c.proc.wait(timeout=10) == 1
    c.close()


def test_sigterm_stops_proxy_and_downstream_cleanly(proxy, home):
    import os
    import signal
    import sys

    import pytest

    from agenttrust.audit import DecisionLog

    if sys.platform == "win32":
        pytest.skip("POSIX signals")
    c = proxy()
    c.initialize()
    os.kill(c.proc.pid, signal.SIGTERM)
    assert c.proc.wait(timeout=10) == 0
    events = [r.get("event") for r in DecisionLog(home.audit_path).records()]
    assert events[-1] == "proxy_stop"


def test_client_disconnect_exits_cleanly(proxy, home):
    from agenttrust.audit import DecisionLog

    c = proxy()
    c.initialize()
    assert c.close() == 0
    events = [r.get("event") for r in DecisionLog(home.audit_path).records()]
    assert events[-1] == "proxy_stop"
