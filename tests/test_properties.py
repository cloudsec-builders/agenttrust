"""Property-based fuzzing of the attack surface (Hypothesis).

Each property states a security invariant the product claims. Default profile
runs in every CI job; HYPOTHESIS_PROFILE=deep (CI job `fuzz`) runs many more
examples.
"""

import datetime as dt
import io
import os
import posixpath

import pytest

pytest.importorskip("hypothesis")  # optional: the minimal-install job runs without dev extras

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from agenttrust.canonical import strict_loads
from agenttrust.errors import PolicyError
from agenttrust.mandate import Constraint, build_mandate, parse_mandate
from agenttrust.mcp.jsonrpc import FramingError, decode
from agenttrust.mcp.proxy import CLIENT_CAPS_META, META_KEYS, McpProxy, RequestRejected
from agenttrust.paths import canonical_path
from agenttrust.policy import _allow_constraint_ok, _allow_rule_matches, _deny_constraint_hits, evaluate

settings.register_profile("default", max_examples=200, deadline=None, suppress_health_check=[HealthCheck.too_slow])
settings.register_profile("deep", max_examples=20000, deadline=None, suppress_health_check=[HealthCheck.too_slow])
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "default"))

# Path-like inputs built from the pieces attackers use, plus arbitrary text.
SEGMENTS = ["src", "SRC", "a", "..", ".", "", "~", "C:", "\\", "é", "é", "\x00", "\n", " ", "ſ", "K"]
pathish = st.one_of(
    st.lists(st.sampled_from(SEGMENTS), max_size=8).map("/".join),
    st.lists(st.sampled_from(SEGMENTS), max_size=8).map("".join),
    st.text(max_size=40),
)
json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=12),
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(st.text(max_size=8), inner, max_size=4),
    max_leaves=12,
)


@given(st.binary(max_size=300))
def test_strict_loads_raises_only_policy_errors(data):
    try:
        strict_loads(data)
    except PolicyError:
        pass


@given(st.binary(max_size=300))
def test_jsonrpc_decode_raises_only_framing_errors(data):
    try:
        decode(data)
    except FramingError:
        pass


@given(pathish)
def test_canonical_path_never_escapes(value):
    try:
        path = canonical_path(value)
    except PolicyError:
        return
    assert canonical_path(path) == path  # idempotent
    assert not path.startswith("/") and "\\" not in path and ".." not in path.split("/")
    assert all(ord(c) >= 0x20 and ord(c) != 0x7F for c in path)
    assert posixpath.normpath("/root/" + path).startswith("/root")  # stays under any root


@given(target=pathish, value=pathish)
def test_anything_an_allow_accepts_the_same_deny_catches(target, value):
    try:
        target = canonical_path(target)
    except PolicyError:
        return
    for constraint in (
        Constraint("path_equals", target),
        Constraint("path_one_of", (target,)),
        Constraint("path_under", target),
        Constraint("equals", value),
        Constraint("one_of", (value,)),
    ):
        if _allow_constraint_ok(constraint, True, value):
            assert _deny_constraint_hits(constraint, True, value), constraint


T0 = dt.datetime(2030, 1, 1, tzinfo=dt.UTC)
MANDATE = parse_mandate(
    build_mandate(
        {
            "subject": {"agent": "a"},
            "server": "s",
            "purpose": "fuzz",
            "rules": [
                {"effect": "allow", "tool": "read", "arguments": {"path": {"path_under": "docs"}}},
                {
                    "effect": "allow",
                    "tool": "write",
                    "arguments": {"path": {"path_equals": "notes/TODO.md"}, "content": {"any": True}},
                },
                {"effect": "allow", "tool": "ping"},
                {"effect": "deny", "tool": "read", "arguments": {"path": {"path_under": "docs/secret"}}},
            ],
        },
        mandate_id="m",
        issuer="i",
        issued_at=T0,
        not_before=T0,
        expires_at=T0 + dt.timedelta(hours=1),
    )
)


@given(
    tool=st.sampled_from(["read", "write", "ping", "delete", ""]) | st.text(max_size=8),
    arguments=json_values | st.dictionaries(st.sampled_from(["path", "content", "x"]), json_values | pathish),
)
def test_evaluation_never_raises_and_allows_only_with_a_matching_rule(tool, arguments):
    d = evaluate(
        MANDATE, agent="a", server="s", tool=tool, arguments=arguments, now=T0 + dt.timedelta(minutes=1), revoked=False
    )
    assert d.decision in ("allow", "deny")
    if d.allowed:
        rules = MANDATE.rules_for(tool)
        assert any(r.effect == "allow" and _allow_rule_matches(r, arguments or {}) for r in rules)
        path = (arguments or {}).get("path")
        if tool == "read":
            assert not canonical_path(path).casefold().startswith("docs/secret")


class _Backend:  # sanitization does not consult the backend
    pass


@given(
    params=st.dictionaries(
        st.sampled_from(["name", "arguments", "_meta", "requestState", "inputResponses", "task", "x"]),
        json_values,
        max_size=6,
    )
)
def test_sanitized_call_contains_only_allowlisted_fields(params):
    proxy = McpProxy(_Backend(), ["true"], client_in=io.BytesIO(), client_out=io.BytesIO())
    proxy._handshake_version = "2025-11-25"
    try:
        clean = proxy._sanitize_request("tools/call", 1, params)
    except RequestRejected:
        return
    assert set(clean["params"]) <= {"name", "arguments", "_meta"}
    meta = clean["params"].get("_meta", {})
    assert set(meta) <= META_KEYS
    assert meta.get(CLIENT_CAPS_META, {}) == {}
    assert isinstance(clean["params"]["name"], str) and clean["params"]["name"]
