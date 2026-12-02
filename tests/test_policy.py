"""Authorization decisions: allow/deny semantics, validity, identity, revocation."""

import datetime as dt

import pytest

from agenttrust.mandate import build_mandate, parse_mandate
from agenttrust.policy import evaluate

T0 = dt.datetime(2030, 1, 1, tzinfo=dt.UTC)
NOW = T0 + dt.timedelta(minutes=5)

RULES = [
    {"effect": "allow", "tool": "read_file", "arguments": {"path": {"path_one_of": ["README.md", "docs/a.md"]}}},
    {"effect": "allow", "tool": "list", "arguments": {"path": {"path_under": "src"}}},
    {
        "effect": "allow",
        "tool": "write_file",
        "arguments": {"path": {"path_equals": "notes/TODO.md"}, "content": {"any": True}},
    },
    {"effect": "allow", "tool": "deploy", "arguments": {"env": {"equals": "staging"}, "dry_run": {"equals": True}}},
    {"effect": "allow", "tool": "search", "arguments": {"q": {"any": True}}, "additional_arguments": "allow"},
    {"effect": "allow", "tool": "ping"},
    {"effect": "deny", "tool": "read_file", "arguments": {"path": {"path_equals": "docs/a.md"}}},
    {"effect": "deny", "tool": "list", "arguments": {"path": {"path_under": "src/secret"}}},
    {"effect": "allow", "tool": "nuke"},
    {"effect": "deny", "tool": "nuke"},
]


def make(rules=RULES, session=None, ttl=dt.timedelta(hours=1)):
    policy = {
        "subject": {"agent": "agent-1", **({"session": session} if session else {})},
        "server": "srv",
        "purpose": "t",
        "rules": rules,
    }
    return parse_mandate(
        build_mandate(policy, mandate_id="m1", issuer="i", issued_at=T0, not_before=T0, expires_at=T0 + ttl)
    )


def decide(tool, args=None, *, m=None, agent="agent-1", server="srv", now=NOW, revoked=False, session=None):
    return evaluate(
        m or make(), agent=agent, server=server, tool=tool, arguments=args, now=now, revoked=revoked, session=session
    )


@pytest.mark.parametrize(
    "tool,args",
    [
        ("read_file", {"path": "README.md"}),
        ("read_file", {"path": "./README.md"}),
        ("list", {"path": "src"}),
        ("list", {"path": "src/pkg/mod"}),
        ("write_file", {"path": "notes/TODO.md", "content": "anything"}),
        ("write_file", {"path": "notes/TODO.md"}),  # "any" also permits omission
        ("deploy", {"env": "staging", "dry_run": True}),
        ("search", {"q": "x", "limit": 5}),
        ("search", {}),
        ("ping", {}),
        ("ping", None),
    ],
)
def test_allowed(tool, args):
    d = decide(tool, args)
    assert d.allowed, d


@pytest.mark.parametrize(
    "tool,args,reason",
    [
        ("read_file", {"path": "docs/a.md"}, "explicit_deny"),
        ("read_file", {"path": "DOCS/A.md"}, "explicit_deny"),  # deny matching is case-insensitive
        ("read_file", {"path": "docs/b.md"}, "argument_not_permitted"),
        ("read_file", {"path": "readme.md"}, "argument_not_permitted"),  # allow matching is exact
        ("read_file", {"path": "../README.md"}, "invalid_path"),
        ("read_file", {"path": "/README.md"}, "invalid_path"),
        ("read_file", {"path": ["README.md"]}, "invalid_path"),
        ("read_file", {}, "explicit_deny"),  # absent arg: deny rule matches
        ("read_file", {"path": "README.md", "follow_symlinks": True}, "argument_not_permitted"),
        ("list", {"path": "srcx"}, "argument_not_permitted"),
        ("list", {"path": "src/secret/key"}, "explicit_deny"),
        ("list", {"path": "SRC/Secret"}, "explicit_deny"),
        ("list", {}, "explicit_deny"),  # absent constrained arg hits a deny
        ("deploy", {"env": "production", "dry_run": True}, "argument_not_permitted"),
        ("deploy", {"env": "staging", "dry_run": 1}, "argument_not_permitted"),  # type-strict
        ("deploy", {"env": "staging", "dry_run": "true"}, "argument_not_permitted"),
        ("ping", {"x": 1}, "argument_not_permitted"),
        ("nuke", {}, "explicit_deny"),
        ("delete", {}, "tool_not_permitted"),
        ("read_file", "README.md", "invalid_arguments"),
        ("", {}, "invalid_request"),
    ],
)
def test_denied(tool, args, reason):
    d = decide(tool, args)
    assert not d.allowed and d.reason == reason, d


def test_visible_tools_exclude_unconditional_deny():
    assert "nuke" not in make().allowed_tools()
    assert "read_file" in make().allowed_tools()


def test_validity_window():
    assert decide("ping", now=T0 - dt.timedelta(seconds=1)).reason == "not_yet_valid"
    assert decide("ping", now=T0).allowed
    assert decide("ping", now=T0 + dt.timedelta(hours=1)).reason == "expired"
    assert decide("ping", now=NOW.replace(tzinfo=None)).reason == "evaluation_error"


def test_revocation_takes_precedence():
    assert decide("ping", revoked=True).reason == "revoked"


def test_identity_and_binding():
    assert decide("ping", agent="agent-2").reason == "agent_mismatch"
    assert decide("ping", server="other").reason == "server_mismatch"
    bound = make(session="sess-1")
    assert decide("ping", m=bound, session=None).reason == "session_mismatch"
    assert decide("ping", m=bound, session="sess-2").reason == "session_mismatch"
    assert decide("ping", m=bound, session="sess-1").allowed


def test_arguments_named_like_identity_have_no_effect():
    # An agent cannot claim another identity through tool arguments.
    d = decide("ping", {"agent": "admin"}, agent="agent-2")
    assert d.reason == "agent_mismatch"
