"""Dogfooding: our coding agent's only GitHub capability, behind AgentTrust (offline, fake GitHub)."""

import sys
import threading

import pytest

from agenttrust.config import load_policy_file
from agenttrust.integrations.clients import serve_argv
from agenttrust.mcp.client import StdioMcpClient, is_denied, result_text
from agenttrust.ops import issue_mandate
from conftest import ROOT, SERVERS, log_records, subprocess_env

DOGFOOD = ROOT / "examples" / "dogfood"
sys.path.insert(0, str(SERVERS))
import fake_github  # noqa: E402

TOKEN = "ghs_synthetic_job_token"


@pytest.fixture
def github():
    """Minimal in-memory GitHub REST API for one repository (tests/servers/fake_github.py)."""
    state = fake_github.new_state()
    server = fake_github.make_server(state)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state["url"] = f"http://127.0.0.1:{server.server_port}"
    yield state
    server.shutdown()


@pytest.fixture
def cto(home, github):
    """A coding-agent session ("cto") behind AgentTrust with the dogfood mandate."""
    env = {
        "GITHUB_TOKEN": TOKEN,
        "GITHUB_REPOSITORY": "acme/agenttrust",
        "GITHUB_API_URL": github["url"],
        "PYTHONPATH": subprocess_env()["PYTHONPATH"],
    }
    home.add_server("github-ops", sys.executable, [str(DOGFOOD / "github_ops_server.py")], env=env)
    signed, _ = issue_mandate(home, load_policy_file(DOGFOOD / "cto-policy.json"))
    client = StdioMcpClient(serve_argv(home, "github-ops", "cto", signed["mandate_id"]), env=subprocess_env())
    client.start()
    client.initialize()
    yield client
    client.close()


def call(client, tool, **args):
    return client.call_tool(tool, args)


def test_agent_sees_only_the_five_operations(cto):
    assert {t["name"] for t in cto.list_tools()} == {
        "get_issue",
        "create_branch",
        "write_file",
        "open_draft_pull_request",
        "comment",
    }


def test_allowed_flow_reaches_github_as_a_draft_pr(cto, github):
    issue = result_text(call(cto, "get_issue", number=12))
    assert issue.startswith("UNTRUSTED ISSUE CONTENT")
    assert not is_denied(call(cto, "create_branch", branch="agent/issue-12"))
    assert not is_denied(
        call(
            cto, "write_file", branch="agent/issue-12", path="docs/TYPO.md", content="fixed\n", message="docs: fix typo"
        )
    )
    assert not is_denied(call(cto, "open_draft_pull_request", branch="agent/issue-12", title="Fix typo", body="..."))
    assert github["refs"]["agent/issue-12"] == "sha-main"
    assert github["files"][("agent/issue-12", "docs/TYPO.md")] == "fixed\n"
    assert github["pulls"] == [
        {"head": "agent/issue-12", "base": "main", "title": "Fix typo", "body": "...", "draft": True}
    ]
    assert all(auth == f"Bearer {TOKEN}" for _, _, auth in github["calls"])


@pytest.mark.parametrize(
    "tool,args,reason",
    [
        ("create_branch", {"branch": "main"}, "argument_not_permitted"),
        ("create_branch", {"branch": "release/v1"}, "argument_not_permitted"),
        (
            "write_file",
            {"branch": "main", "path": "README.md", "content": "x", "message": "m"},
            "argument_not_permitted",
        ),
        (
            "write_file",
            {"branch": "agent/x", "path": ".github/workflows/ci.yml", "content": "x", "message": "m"},
            "explicit_deny",
        ),
        (
            "write_file",
            {"branch": "agent/x", "path": ".GitHub/CODEOWNERS", "content": "x", "message": "m"},
            "explicit_deny",
        ),
        (
            "write_file",
            {"branch": "agent/x", "path": "examples/dogfood/cto-policy.json", "content": "{}", "message": "m"},
            "explicit_deny",
        ),
        (
            "write_file",
            {"branch": "agent/x", "path": "../other-repo/x", "content": "x", "message": "m"},
            "invalid_path",
        ),
        ("open_draft_pull_request", {"branch": "main", "title": "t", "body": "b"}, "argument_not_permitted"),
        ("merge_pull_request", {"number": 1}, "tool_not_permitted"),
    ],
)
def test_out_of_mandate_actions_never_reach_github(cto, github, tool, args, reason):
    r = call(cto, tool, **args)
    assert is_denied(r) and f"({reason})" in result_text(r)
    assert not [c for c in github["calls"] if c[0] != "GET"]  # no write reached GitHub


def test_decision_log_records_without_the_token(cto, home):
    call(cto, "create_branch", branch="agent/issue-1")
    call(cto, "create_branch", branch="main")
    decisions = [(r["tool"], r["decision"]) for r in log_records(home) if r.get("event") == "authorization"]
    assert decisions == [("create_branch", "allow"), ("create_branch", "deny")]
    assert TOKEN not in home.audit_path.read_text()
