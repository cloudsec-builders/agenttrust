"""Policy authoring: draft from a tools snapshot, observation mode, suggest from observed calls."""

import datetime as dt
import json

import pytest

from agenttrust.ops import draft_policy, issue_mandate, suggest_policy
from conftest import cli, log_records, received, recorder_policy

TOOLS = [
    {
        "name": "read_doc",
        "inputSchema": {"type": "object", "required": ["path"]},
        "annotations": {"readOnlyHint": True},
    },
    {"name": "status", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}},
    {"name": "drop_db", "inputSchema": {"type": "object"}, "annotations": {"destructiveHint": True}},
    {"name": "send_mail", "inputSchema": {"type": "object"}},
]
POLICY = recorder_policy(
    rules=[
        {"effect": "allow", "tool": "echo", "arguments": {"msg": {"one_of": ["hi"]}}},
        {"effect": "deny", "tool": "hidden_admin"},
    ]
)


def calls(log):
    return [m["params"] for m in received(log) if m.get("method") == "tools/call"]


def test_draft_from_snapshot():
    draft = draft_policy(TOOLS, "claude-code", "srv")
    rules = {r["tool"]: r for r in draft["rules"]}
    assert rules["read_doc"]["arguments"] == {"path": {"equals": "CHANGE_ME"}}
    assert rules["status"]["effect"] == "allow" and "arguments" not in rules["status"]
    assert rules["drop_db"]["effect"] == "deny"
    assert "send_mail" not in rules  # unannotated: stays denied by default


def test_issue_refuses_placeholders(home, tmp_path):
    tools = tmp_path / "tools.json"
    tools.write_text(json.dumps(TOOLS))
    draft = tmp_path / "draft.json"
    draft.write_text(cli("policy", "draft", "--tools", tools, "--server", "srv", home=home, check=True).stdout)
    v = cli("policy", "validate", draft, home=home)
    assert v.returncode == 0 and "CHANGE_ME" in v.stderr
    r = cli("mandate", "issue", draft, home=home)
    assert r.returncode == 2 and "CHANGE_ME" in r.stderr


@pytest.fixture
def observed(inproc):
    p = inproc(POLICY)
    p.authorizer.observe_until = dt.datetime.now(dt.UTC) + dt.timedelta(minutes=5)
    p.initialize()
    return p


def test_observe_lets_unplanned_calls_through_and_logs_them(observed, recorder, home):
    names = {t["name"] for t in observed.request("tools/list")["result"]["tools"]}
    assert {"echo", "env_dump"} <= names and "hidden_admin" not in names  # explicit deny stays hidden
    assert not observed.request("tools/call", {"name": "echo", "arguments": {"msg": "hello"}})["result"].get("isError")
    assert not observed.request("tools/call", {"name": "env_dump", "arguments": {}})["result"].get("isError")
    assert [c["name"] for c in calls(recorder)] == ["echo", "env_dump"]
    obs = [r for r in log_records(home) if r.get("reason") == "observed"]
    assert [(r["tool"], r["would_deny"]) for r in obs] == [
        ("echo", "argument_not_permitted"),
        ("env_dump", "tool_not_permitted"),
    ]
    assert obs[0]["observed_arguments"] == {"msg": "hello"}


@pytest.mark.parametrize(
    "call,reason",
    [
        ({"name": "hidden_admin", "arguments": {}}, "explicit_deny"),
        ({"name": "echo", "arguments": {"msg": "ghp_" + "a" * 36}}, None),  # allowed, but value redacted in log
    ],
)
def test_observe_keeps_hard_denials_and_redacts(observed, recorder, home, call, reason):
    r = observed.request("tools/call", call)["result"]
    if reason:
        assert r["isError"] and f"({reason})" in r["content"][0]["text"]
        assert calls(recorder) == []
    else:
        assert "ghp_" not in home.audit_path.read_text()


def test_observe_expires(inproc, recorder):
    p = inproc(POLICY)
    p.authorizer.observe_until = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1)
    p.initialize()
    r = p.request("tools/call", {"name": "env_dump", "arguments": {}})["result"]
    assert r["isError"] and "(tool_not_permitted)" in r["content"][0]["text"]
    assert calls(recorder) == []


def test_suggest_builds_rules_from_observed_calls(observed, home):
    for msg in ("hello", "bonjour", "hello", "x" * 300):  # the last one is redacted in the log
        observed.request("tools/call", {"name": "echo", "arguments": {"msg": msg}})
    observed.request("tools/call", {"name": "env_dump", "arguments": {}})
    policy, warnings = suggest_policy(home, observed.authorizer.mandate.mandate_id)
    added = policy["rules"][len(POLICY["rules"]) :]
    echo = next(r for r in added if r["tool"] == "echo")
    assert echo["arguments"] == {"msg": {"one_of": ["bonjour", "hello"]}}
    assert any(r["tool"] == "env_dump" and "arguments" not in r for r in added)
    assert warnings == ["echo.msg: 1 observed value(s) were redacted; add them by hand"]
    issue_mandate(home, policy)  # the suggestion is a valid policy


def test_suggest_placeholder_when_every_value_redacted(observed, home):
    observed.request("tools/call", {"name": "echo", "arguments": {"msg": "token=" + "z" * 10}})
    policy, _ = suggest_policy(home, observed.authorizer.mandate.mandate_id)
    assert policy["rules"][-1]["arguments"] == {"msg": {"equals": "CHANGE_ME"}}


def test_serve_observe_flag_limits(home, recorder):
    signed, _ = issue_mandate(home, POLICY)
    base = ["serve", "--server", "rec", "--agent", "claude-code", "--mandate", signed["mandate_id"]]
    assert cli(*base, "--observe", "2h", home=home).returncode == 2
    assert cli(*base, "--observe", "soon", home=home).returncode == 2
