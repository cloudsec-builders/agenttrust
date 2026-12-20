"""Dogfooding: our coding agent's only GitHub capability, behind AgentTrust (offline, fake GitHub)."""

import json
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


def session(home, github, policy, base_sha="sha-read"):
    env = {
        "BASE_SHA": base_sha,
        "GITHUB_TOKEN": TOKEN,
        "GITHUB_REPOSITORY": "acme/agenttrust",
        "GITHUB_API_URL": github["url"],
        "PYTHONPATH": subprocess_env()["PYTHONPATH"],
    }
    home.add_server("github-ops", sys.executable, [str(DOGFOOD / "github_ops_server.py")], env=env)
    signed, _ = issue_mandate(home, policy)
    client = StdioMcpClient(
        serve_argv(home, "github-ops", policy["subject"]["agent"], signed["mandate_id"]), env=subprocess_env()
    )
    client.start()
    client.initialize()
    return client


@pytest.fixture
def cto(home, github):
    """A coding-agent session ("cto") behind AgentTrust with the dogfood mandate."""
    client = session(home, github, load_policy_file(DOGFOOD / "cto-policy.json"))
    yield client
    client.close()


def ciso_policy(pr):
    # As run_offline.sh does: the placeholder is replaced by the number when the mandate is issued.
    policy = load_policy_file(DOGFOOD / "ciso-policy.json")
    if pr is not None:
        policy = json.loads(json.dumps(policy).replace('"PR_NUMBER"', str(pr)))
    return policy


@pytest.fixture
def ciso(home, github):
    """A reviewer session ("ciso") whose mandate names pull request 12."""
    client = session(home, github, ciso_policy(12))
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


def test_no_branch_without_the_commit_the_agent_read(home, github):
    client = session(home, github, load_policy_file(DOGFOOD / "cto-policy.json"), base_sha="")
    try:
        assert "BASE_SHA is not configured" in result_text(call(client, "create_branch", branch="agent/issue-12"))
    finally:
        client.close()
    assert github["refs"] == {"main": "sha-main"}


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
    # From the commit the agent read, although main has moved on (sha-main) since.
    assert github["refs"]["agent/issue-12"] == "sha-read"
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
        # ".." in a path_under argument is rejected by canonical_path before any rule is evaluated.
        ("create_branch", {"branch": "agent/../main"}, "invalid_path"),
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
        (
            "write_file",
            {"branch": "agent/x", "path": "docs/../.github/workflows/ci.yml", "content": "x", "message": "m"},
            "invalid_path",
        ),
        # "./" is dropped by canonical_path, so the deny rule on examples/dogfood still matches.
        (
            "write_file",
            {"branch": "agent/x", "path": "./examples/dogfood/cto-policy.json", "content": "{}", "message": "m"},
            "explicit_deny",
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


def test_ciso_reads_and_comments_on_its_pull_request_only(ciso, github):
    assert {t["name"] for t in ciso.list_tools()} == {"get_pull_request", "comment"}
    pull = result_text(call(ciso, "get_pull_request", number=12))
    assert pull.startswith("UNTRUSTED PULL REQUEST CONTENT") and "--- diff\n+# Reviewer" in pull
    assert not is_denied(call(ciso, "comment", number=12, body="advisory review"))
    assert github["comments"] == [{"body": "advisory review"}]


@pytest.mark.parametrize(
    "tool,args,reason",
    [
        ("get_pull_request", {"number": 13}, "argument_not_permitted"),
        ("get_pull_request", {"number": "12"}, "argument_not_permitted"),
        ("comment", {"number": 13, "body": "x"}, "argument_not_permitted"),
        ("get_issue", {"number": 12}, "tool_not_permitted"),
        ("create_branch", {"branch": "agent/x"}, "tool_not_permitted"),
        (
            "write_file",
            {"branch": "agent/x", "path": "README.md", "content": "x", "message": "m"},
            "tool_not_permitted",
        ),
        ("open_draft_pull_request", {"branch": "agent/x", "title": "t", "body": "b"}, "tool_not_permitted"),
    ],
)
def test_ciso_cannot_act_outside_its_pull_request(ciso, github, tool, args, reason):
    r = call(ciso, tool, **args)
    assert is_denied(r) and f"({reason})" in result_text(r)
    assert not [c for c in github["calls"] if c[0] != "GET"]


def test_ciso_template_without_a_number_allows_nothing(home, github):
    client = session(home, github, ciso_policy(None))
    try:
        assert is_denied(call(client, "get_pull_request", number=12))
        assert is_denied(call(client, "comment", number=12, body="x"))
    finally:
        client.close()
    assert not github["calls"]
