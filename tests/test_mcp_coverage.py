"""AT-03: MCP authorization coverage.

Fields and interactions that 0.2.1 does not support must be rejected *before*
anything reaches the downstream server. Every test checks the recorder's log
of received messages.
"""

import json

import pytest

from agenttrust.mcp.client import is_denied, result_text
from conftest import received, wait_until

MODERN = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}


def calls(log):
    return [m for m in received(log) if m.get("method") == "tools/call"]


@pytest.mark.parametrize(
    "extra",
    [
        {"requestState": "opaque-state-from-a-previous-round"},
        {"inputResponses": {"login": {"action": "accept", "content": {"token": "x"}}}},
        {"inputResponses": {}, "requestState": "s"},
        {"task": {"ttl": 60000}},
        {"unexpectedField": 1},
    ],
)
def test_unsupported_call_fields_rejected_before_forwarding(proxy, recorder, extra):
    c = proxy()
    c.initialize()
    r = c.request("tools/call", {"name": "echo", "arguments": {"msg": "hi"}, **extra})
    assert r["error"]["code"] == -32602
    assert "does not support" in r["error"]["message"]
    assert calls(recorder) == []


def test_supported_call_still_works_and_is_rebuilt_from_allowlist(proxy, recorder):
    c = proxy()
    c.initialize()
    r = c.request(
        "tools/call",
        {
            "name": "echo",
            "arguments": {"msg": "hi"},
            "_meta": {"progressToken": "p1", "vendor/secret-flag": True, **MODERN},
        },
    )
    assert not is_denied(r)
    (fwd,) = calls(recorder)
    assert set(fwd["params"]) == {"name", "arguments", "_meta"}
    assert fwd["params"]["_meta"] == {"progressToken": "p1", **MODERN}  # vendor key dropped, caps emptied


@pytest.mark.parametrize("arguments", [None, "x", ["a"], 5])
def test_non_object_arguments_rejected(proxy, recorder, arguments):
    c = proxy()
    c.initialize()
    r = c.request("tools/call", {"name": "env_dump", "arguments": arguments})
    assert r["error"]["code"] == -32602
    assert calls(recorder) == []


def test_client_capabilities_never_reach_downstream(proxy, recorder):
    c = proxy()
    c.request(
        "initialize",
        {
            "protocolVersion": "2025-11-25",
            "capabilities": {"sampling": {}, "elicitation": {}, "roots": {"listChanged": True}, "tasks": {}},
            "clientInfo": {"name": "t", "version": "1"},
        },
    )
    init = next(m for m in received(recorder) if m.get("method") == "initialize")
    assert init["params"]["capabilities"] == {}
    caps = {"sampling": {}, "elicitation": {}, "extensions": {"io.modelcontextprotocol/tasks": {}}}
    c.request(
        "tools/call",
        {"name": "env_dump", "arguments": {}, "_meta": {**MODERN, "io.modelcontextprotocol/clientCapabilities": caps}},
    )
    (fwd,) = calls(recorder)
    assert fwd["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"] == {}


def test_input_required_result_not_relayed(proxy, recorder, home):
    from conftest import log_records

    c = proxy()
    c.initialize()
    r = c.call_tool("need_input", {})
    assert is_denied(r) and "input_required" in result_text(r)
    assert "Enter your token" not in json.dumps(r)  # the embedded elicitation never reaches the client
    assert "opaque-server-state" not in json.dumps(r)
    outcomes = [x for x in log_records(home) if x.get("event") == "outcome"]
    assert outcomes[-1]["outcome"] == "input_required_rejected"
    # The client cannot continue the round trip either.
    retry = c.request("tools/call", {"name": "need_input", "arguments": {}, "requestState": "opaque-server-state"})
    assert retry["error"]["code"] == -32602
    assert len(calls(recorder)) == 1


def test_task_result_not_relayed(proxy, recorder, home):
    from conftest import log_records

    c = proxy()
    c.initialize()
    r = c.call_tool("make_task", {})
    assert is_denied(r) and "may still be running" in result_text(r)
    assert "t-1" not in json.dumps(r)
    assert [x for x in log_records(home) if x.get("event") == "outcome"][-1]["outcome"] == "task_rejected"


def test_task_only_tools_hidden(proxy):
    c = proxy()
    c.initialize()
    assert "task_only" not in {t["name"] for t in c.list_tools()}


@pytest.mark.parametrize(
    "tool,method",
    [
        ("ask_roots", "roots/list"),
        ("ask_elicitation", "elicitation/create"),
        ("ask_sampling", "sampling/createMessage"),
    ],
)
def test_server_initiated_requests_blocked(proxy, recorder, tool, method):
    c = proxy()
    c.initialize()
    r = c.call_tool(tool, {})
    reply = json.loads(result_text(r))
    assert reply["error"]["code"] == -32601 and "blocked" in reply["error"]["message"]
    assert not any(n.get("method") == method for n in c.notifications)


def test_unknown_modern_protocol_version_rejected(proxy, recorder):
    c = proxy()
    meta = {"io.modelcontextprotocol/protocolVersion": "2099-01-01", "io.modelcontextprotocol/clientCapabilities": {}}
    r = c.request("tools/call", {"name": "echo", "arguments": {"msg": "hi"}, "_meta": meta})
    assert r["error"]["code"] == -32022
    assert r["error"]["data"] == {"supported": ["2026-07-28"], "requested": "2099-01-01"}
    assert calls(recorder) == []


def test_call_without_negotiated_version_rejected(proxy, recorder):
    c = proxy()  # no initialize, no modern _meta
    r = c.request("tools/call", {"name": "echo", "arguments": {"msg": "hi"}})
    assert r["error"]["code"] == -32600
    assert calls(recorder) == []


def test_discover_versions_filtered(proxy):
    c = proxy()
    r = c.request("server/discover", {"_meta": MODERN})
    assert r["result"]["supportedVersions"] == ["2026-07-28"]
    assert set(r["result"]["capabilities"]) <= {"tools", "logging"}


def test_unsupported_negotiated_version_refused(inproc, recorder):
    p = inproc(env={"RECORDER_VERSION": "1999-01-01"})
    r = p.initialize()
    assert r["error"]["code"] == -32602 and "unsupported protocol version" in r["error"]["message"]
    call = p.request("tools/call", {"name": "echo", "arguments": {"msg": "hi"}})
    assert call["error"]["code"] == -32600
    assert calls(recorder) == []


def test_unknown_fields_stripped_from_other_requests_and_notifications(proxy, recorder):
    c = proxy()
    c.initialize()
    c.request("tools/list", {"cursor": None, "includeHidden": True})
    c.notify("notifications/cancelled", {"requestId": 99, "reason": "x", "evil": 1})
    c.notify("notifications/roots/list_changed", {})
    c.request("ping", {})
    wait_until(lambda: any(m.get("method") == "ping" for m in received(recorder)))
    msgs = received(recorder)
    tl = next(m for m in msgs if m.get("method") == "tools/list")
    assert "includeHidden" not in tl["params"]
    cancelled = next(m for m in msgs if m.get("method") == "notifications/cancelled")
    assert "evil" not in cancelled["params"]
    assert not any(m.get("method") == "notifications/roots/list_changed" for m in msgs)
