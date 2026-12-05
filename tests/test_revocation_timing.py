"""AT-04: when revocation (and expiry) take effect, tested deterministically.

| Stage of the call when revocation is committed | Expected                              |
|-----------------------------------------------|----------------------------------------|
| before authorization (new call)               | denied, not forwarded                  |
| after authorization, before forwarding        | aborted, not forwarded                 |
| after forwarding, while executing downstream  | NOT cancelled; result relayed; outcome |
|                                               | records mandate_revoked_at_outcome     |
| response arriving after revocation            | relayed (the operation already ran)    |
"""

import datetime as dt

from agenttrust.errors import AuditError
from agenttrust.ops import revoke
from conftest import log_records, received, wait_until

ECHO = {"name": "echo", "arguments": {"msg": "hi"}}


def calls(log):
    return [m for m in received(log) if m.get("method") == "tools/call"]


def events(home, kind):
    return [r for r in log_records(home) if r.get("event") == kind]


def test_new_call_after_revocation_is_denied(inproc, recorder, home):
    p = inproc()
    p.initialize()
    revoke(home, p.authorizer.mandate.mandate_id)
    r = p.request("tools/call", ECHO)
    assert r["result"]["isError"] and "(revoked)" in r["result"]["content"][0]["text"]
    assert calls(recorder) == []


def test_revoked_after_authorization_before_forwarding_is_not_forwarded(inproc, recorder, home):
    p = inproc()
    p.initialize()
    original = p.authorizer.authorize_tool_call

    def authorize_then_revoke(*a, **k):
        decision = original(*a, **k)
        assert decision.allowed
        revoke(home, p.authorizer.mandate.mandate_id, "revoked mid-flight")
        return decision

    p.authorizer.authorize_tool_call = authorize_then_revoke
    r = p.request("tools/call", ECHO)
    assert r["result"]["isError"] and "(revoked)" in r["result"]["content"][0]["text"]
    assert calls(recorder) == []
    auth, fwd = events(home, "authorization")[-1], events(home, "forward")[-1]
    assert auth["decision"] == "allow" and auth["call_id"] == fwd["call_id"]
    assert fwd["status"] == "aborted" and fwd["reason"] == "revoked"
    assert not events(home, "outcome")


def test_expired_after_authorization_before_forwarding_is_not_forwarded(inproc, recorder, home):
    p = inproc()
    p.initialize()
    valid = dt.datetime.now(dt.UTC)
    later = p.authorizer.mandate.expires_at + dt.timedelta(seconds=1)
    times = iter([valid, later])
    p.authorizer.clock = lambda: next(times)
    r = p.request("tools/call", ECHO)
    assert r["result"]["isError"] and "(expired)" in r["result"]["content"][0]["text"]
    assert calls(recorder) == []


def test_revocation_during_execution_does_not_cancel_and_result_is_relayed(inproc, recorder, home, tmp_path):
    gate = tmp_path / "gate"
    p = inproc(env={"RECORDER_GATE": str(gate)})
    p.initialize()
    p.send({"jsonrpc": "2.0", "id": "long", "method": "tools/call", "params": {"name": "wait_gate", "arguments": {}}})
    wait_until(lambda: len(calls(recorder)) == 1)  # forwarded and executing downstream
    revoke(home, p.authorizer.mandate.mandate_id)
    gate.touch()  # the downstream operation completes after the revocation
    r = p.wait_for("long")
    assert r["result"]["content"][0]["text"] == "gate passed"
    outcome = events(home, "outcome")[-1]
    assert outcome["outcome"] == "completed" and outcome["mandate_revoked_at_outcome"] is True
    # ...but the next call is denied.
    assert p.request("tools/call", ECHO)["result"]["isError"]
    assert len(calls(recorder)) == 1


def test_cancellation_is_only_requested(inproc, recorder, home, tmp_path):
    gate = tmp_path / "gate"
    p = inproc(env={"RECORDER_GATE": str(gate)})
    p.initialize()
    p.send({"jsonrpc": "2.0", "id": "long", "method": "tools/call", "params": {"name": "wait_gate", "arguments": {}}})
    wait_until(lambda: len(calls(recorder)) == 1)
    p.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": "long"}})
    wait_until(lambda: any(o["outcome"] == "cancel_requested" for o in events(home, "outcome")))
    gate.touch()
    r = p.wait_for("long")  # this server ignores cancellation; the result still arrives
    assert "result" in r
    wait_until(lambda: any(m.get("method") == "notifications/cancelled" for m in received(recorder)))
    outcomes = [o["outcome"] for o in events(home, "outcome")]
    assert outcomes[-2:] == ["cancel_requested", "completed"]


def test_downstream_exit_records_unknown_outcome(inproc, recorder, home):
    p = inproc()
    p.initialize()
    r = p.request("tools/call", {"name": "crash", "arguments": {}})
    assert "error" in r
    assert events(home, "outcome")[-1]["outcome"] == "unknown"


def test_forward_record_failure_aborts_forwarding(inproc, recorder, home):
    p = inproc()
    p.initialize()
    real = p.authorizer.log.append

    def fail_on_forward(event):
        if event.get("event") == "forward":
            raise AuditError("disk full (simulated)")
        return real(event)

    p.authorizer.log.append = fail_on_forward
    r = p.request("tools/call", ECHO)
    text = r["result"]["content"][0]["text"]
    assert r["result"]["isError"] and "(audit_unavailable)" in text
    assert "disk full" not in text  # internal detail is not shown to the agent
    assert calls(recorder) == []
