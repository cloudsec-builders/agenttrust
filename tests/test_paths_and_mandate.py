"""Mandate schema validation and resource canonicalization (negative-heavy)."""

import copy
import datetime as dt

import pytest

from agenttrust.canonical import strict_loads
from agenttrust.errors import PolicyError
from agenttrust.mandate import build_mandate, parse_mandate
from agenttrust.paths import canonical_path, is_under, loose_path

NOW = dt.datetime(2030, 1, 1, tzinfo=dt.UTC)
POLICY = {
    "subject": {"agent": "claude-code"},
    "server": "demo-fs",
    "purpose": "tests",
    "rules": [{"effect": "allow", "tool": "read_file", "arguments": {"path": {"path_equals": "README.md"}}}],
}


def mandate(**overrides):
    doc = build_mandate(
        POLICY,
        mandate_id="m1",
        issuer="local:test",
        issued_at=NOW,
        not_before=NOW,
        expires_at=NOW + dt.timedelta(hours=1),
    )
    doc.update(overrides)
    return doc


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("README.md", "README.md"),
        ("./README.md", "README.md"),
        ("src//app.py", "src/app.py"),
        ("src/", "src"),
        (".", "."),
        ("./", "."),
    ],
)
def test_canonical_path_accepts(raw, expected):
    assert canonical_path(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "/etc/passwd",
        "../x",
        "a/../../x",
        "a/..",
        "~/x",
        "~root",
        "C:/x",
        "c:\\x",
        "a\\b",
        "a\x00b",
        "a\nb",
        "e\u0301.txt",  # combining accent: not NFC
        "x" * 2000,
        None,
        5,
        ["a"],
    ],
)
def test_canonical_path_rejects(raw):
    with pytest.raises(PolicyError):
        canonical_path(raw)


def test_loose_path_and_under():
    assert loose_path("Notes/TODO.md") == loose_path("notes/todo.md")
    assert is_under("src/a.py", "src")
    assert is_under("src", "src")
    assert not is_under("srcx/a.py", "src")
    assert not is_under(".", "src")
    assert is_under("anything", ".")


def test_valid_mandate_parses():
    m = parse_mandate(mandate())
    assert m.agent == "claude-code" and m.allowed_tools() == {"read_file"}


@pytest.mark.parametrize(
    "mutate,message",
    [
        (lambda d: d.update(version=1), "version"),
        (lambda d: d.update(extra=True), "unknown"),
        (lambda d: d.pop("purpose"), "missing"),
        (lambda d: d.update(purpose=""), "purpose"),
        (lambda d: d.update(mandate_id="../evil"), "mandate_id"),
        (lambda d: d["subject"].update(agent="a b"), "agent"),
        (lambda d: d["subject"].update(role="admin"), "subject"),
        (lambda d: d.update(expires_at="2030-01-01T00:00:00"), "expires_at"),
        (lambda d: d.update(expires_at="2029-12-31T00:00:00Z"), "not_before"),
        (lambda d: d.update(expires_at="2030-03-01T00:00:00Z"), "30 days"),
        (lambda d: d.update(rules=[]), "rules"),
        (lambda d: d["rules"][0].update(effect="maybe"), "effect"),
        (lambda d: d["rules"][0].update(tool="read_*"), "tool"),
        (lambda d: d["rules"][0].update(scope="all"), "unknown"),
        (lambda d: d["rules"][0].update(arguments={"path": {"path_equals": "./README.md"}}), "canonical"),
        (lambda d: d["rules"][0].update(arguments={"path": {"path_equals": "../x"}}), "'..'"),
        (lambda d: d["rules"][0].update(arguments={"path": {"glob": "*.md"}}), "operator"),
        (lambda d: d["rules"][0].update(arguments={"path": {"equals": "*"}}), "wildcard"),
        (lambda d: d["rules"][0].update(arguments={"path": {"any": False}}), "any"),
        (lambda d: d["rules"][0].update(arguments={"path": {"one_of": []}}), "one_of"),
        (lambda d: d["rules"][0].update(arguments={"n": {"equals": 1.5}}), "floating"),
        (lambda d: d["rules"][0].update(arguments={"path": {"equals": "a", "one_of": ["b"]}}), "exactly one"),
        (lambda d: d["rules"][0].update(effect="deny"), "grants nothing"),
        (
            lambda d: d["rules"].append({"effect": "deny", "tool": "x", "additional_arguments": "allow"}),
            "additional_arguments",
        ),
    ],
)
def test_invalid_mandates_rejected(mutate, message):
    doc = copy.deepcopy(mandate())
    mutate(doc)
    with pytest.raises(PolicyError, match=message):
        parse_mandate(doc)


def test_policy_cannot_set_issuer_or_validity():
    bad = dict(POLICY, issuer="someone-else")
    with pytest.raises(PolicyError, match="unknown policy fields"):
        build_mandate(
            bad, mandate_id="m", issuer="i", issued_at=NOW, not_before=NOW, expires_at=NOW + dt.timedelta(hours=1)
        )


@pytest.mark.parametrize(
    "text",
    [
        '{"a": 1, "a": 2}',
        '{"x": NaN}',
        '{"x": Infinity}',
        '{"params": {"arguments": {"path": "README.md", "path": "/etc/passwd"}}}',
    ],
)
def test_strict_json_rejects_ambiguity(text):
    with pytest.raises(PolicyError):
        strict_loads(text)


@pytest.mark.parametrize("raw", ["./~", ".//~user/x", "./C:x", "./c:/x"])
def test_normalization_cannot_produce_home_or_drive_paths(raw):
    # Regression (property-based fuzzing): these used to canonicalize to a form that is itself rejected.
    with pytest.raises(PolicyError):
        canonical_path(raw)
