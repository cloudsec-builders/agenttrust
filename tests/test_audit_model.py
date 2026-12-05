"""AT-10: the decision log distinguishes decision, forwarding and outcome,
and keeps sensitive data out of logs and agent-facing messages."""

from agenttrust.mcp.client import is_denied, result_text
from conftest import cli, log_records, recorder_policy


def by_call(home):
    out = {}
    for r in log_records(home):
        if r.get("call_id"):
            out.setdefault(r["call_id"], []).append(r)
    return out


POLICY = recorder_policy(
    rules=[
        {"effect": "allow", "tool": "echo", "arguments": {"msg": {"any": True}}},
        {"effect": "allow", "tool": "fail"},
        {"effect": "allow", "tool": "proto_error"},
        {"effect": "deny", "tool": "hidden_admin", "description": "Administrative tools are never delegated"},
    ]
)


def test_each_call_has_decision_forward_and_outcome(proxy, home):
    c = proxy(POLICY)
    c.initialize()
    c.call_tool("echo", {"msg": "RESULT-CANARY-5d1f"})
    c.call_tool("fail", {})
    c.call_tool("proto_error", {})
    c.call_tool("hidden_admin", {})
    flows = sorted(tuple(r["event"] for r in recs) for recs in by_call(home).values())
    assert flows == sorted(
        [
            ("authorization", "forward", "outcome"),
            ("authorization", "forward", "outcome"),
            ("authorization", "forward", "outcome"),
            ("authorization",),  # denied: never forwarded, no outcome
        ]
    )
    outcomes = {recs[0]["tool"]: recs[-1].get("outcome") for recs in by_call(home).values()}
    assert outcomes == {
        "echo": "completed",
        "fail": "tool_error",
        "proto_error": "protocol_error",
        "hidden_admin": None,
    }
    proto = next(recs for recs in by_call(home).values() if recs[0]["tool"] == "proto_error")
    assert proto[-1]["error_code"] == -32602
    raw = home.audit_path.read_text()
    assert "RESULT-CANARY-5d1f" not in raw  # neither arguments nor results are logged


def test_log_view_distinguishes_records(proxy, home):
    c = proxy(POLICY)
    c.initialize()
    c.call_tool("echo", {"msg": "x"})
    out = cli("log", "-n", "20", home=home, check=True).stdout
    assert "ALLOW echo" in out and "FWD   echo" in out and "OUT   echo outcome=completed" in out


def test_agent_messages_do_not_leak_internal_details(proxy, home):
    c = proxy(POLICY)
    c.initialize()
    home.revocations_path.write_text("{ corrupt")
    r = c.call_tool("echo", {"msg": "x"})
    text = result_text(r)
    assert is_denied(r) and "(revocation_state_unavailable)" in text
    assert str(home.root) not in text and "corrupt" not in text and "mdt_" not in text
    # The detail is kept locally.
    last = [x for x in log_records(home) if x.get("event") == "authorization"][-1]
    assert "corrupt" in last["detail"]


def test_explicit_deny_shows_author_description_only(proxy, home):
    c = proxy(POLICY)
    c.initialize()
    text = result_text(c.call_tool("hidden_admin", {}))
    assert "Administrative tools are never delegated" in text
    assert str(home.root) not in text


def test_denied_argument_values_not_echoed_to_agent(proxy):
    c = proxy()
    c.initialize()
    text = result_text(c.call_tool("echo", {"msg": "ghp_" + "a" * 36}))
    assert "ghp_" not in text
