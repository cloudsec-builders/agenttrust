"""Signatures, revocation state and the decision log (fail-closed behaviour)."""

import copy
import datetime as dt
import json
import sys

import pytest

from agenttrust.audit import DecisionLog, redact_value
from agenttrust.errors import AuditError, RevocationError, SignatureError
from agenttrust.ops import example_policy, issue_mandate, revoke
from agenttrust.revocation import RevocationStore
from agenttrust.service import Authorizer, TrustedContext, find_current_mandate, load_verified_mandate
from agenttrust.signing import IssuerKey, load_trusted_keys, verify_mandate


def _flip(value, index):
    chars = list(value)
    chars[index] = "B" if chars[index] != "B" else "C"
    return "".join(chars)


def test_issue_and_verify(home):
    signed, path = issue_mandate(home, example_policy())
    m = load_verified_mandate(path, home.trusted_keys_dir)
    assert m.mandate_id == signed["mandate_id"]
    assert m.issuer == "local:test"
    if sys.platform != "win32":
        assert (path.stat().st_mode & 0o077) == 0


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["rules"].append({"effect": "allow", "tool": "delete_directory"}),
        lambda d: d.update(expires_at="2099-01-01T00:00:00Z"),
        lambda d: d["subject"].update(agent="other"),
        lambda d: d.update(issuer="local:someone-else"),
        lambda d: d["signature"].update(value=_flip(d["signature"]["value"], 10)),
        lambda d: d["signature"].update(value=_flip(d["signature"]["value"], -1)),  # padding bits
        lambda d: d.pop("signature"),
        lambda d: d["signature"].update(alg="none"),
        lambda d: d["signature"].update(key_id="ed25519:0000000000000000"),
        lambda d: d["signature"].update(value="!!!"),
    ],
)
def test_tampering_detected(home, mutate):
    signed, _ = issue_mandate(home, example_policy())
    doc = copy.deepcopy(signed)
    mutate(doc)
    with pytest.raises(SignatureError):
        verify_mandate(doc, load_trusted_keys(home.trusted_keys_dir))


def test_untrusted_issuer_rejected(home, tmp_path):
    signed, _ = issue_mandate(home, example_policy())
    other = IssuerKey.generate()
    forged = other.sign({k: v for k, v in signed.items() if k != "signature"})
    with pytest.raises(SignatureError, match="untrusted"):
        verify_mandate(forged, load_trusted_keys(home.trusted_keys_dir))


def test_revocation_store(home):
    store = RevocationStore(home.revocations_path)
    assert not store.is_revoked("m1")
    assert store.revoke("m1", reason="r") is True
    assert store.revoke("m1") is False
    assert store.is_revoked("m1")


@pytest.mark.parametrize("damage", ["delete", "corrupt", "wrong_shape", "duplicate_keys"])
def test_revocation_state_failure_is_an_error(home, damage):
    path = home.revocations_path
    if damage == "delete":
        path.unlink()
    elif damage == "corrupt":
        path.write_text("{")
    elif damage == "wrong_shape":
        path.write_text(json.dumps({"version": 1, "revoked": []}))
    else:
        path.write_text('{"version": 1, "revoked": {}, "revoked": {}}')
    with pytest.raises(RevocationError):
        RevocationStore(path).is_revoked("m1")


def _authorizer(home, log_path=None):
    _, path = issue_mandate(home, example_policy())
    a = Authorizer.from_home(home, path, TrustedContext("claude-code", "demo-fs"))
    if log_path:
        a.log = DecisionLog(log_path)
    return a


def test_authorizer_denies_when_revocation_unavailable(home):
    a = _authorizer(home)
    home.revocations_path.unlink()
    d = a.authorize_tool_call("read_file", {"path": "README.md"})
    assert d.reason == "revocation_state_unavailable"


def test_authorizer_denies_after_revoke(home):
    a = _authorizer(home)
    assert a.authorize_tool_call("read_file", {"path": "README.md"}).allowed
    revoke(home, a.mandate.mandate_id, "test")
    assert a.authorize_tool_call("read_file", {"path": "README.md"}).reason == "revoked"


def test_authorizer_denies_allow_when_log_unwritable(home, tmp_path):
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x")
    a = _authorizer(home, log_path=blocker / "decisions.jsonl")
    d = a.authorize_tool_call("read_file", {"path": "README.md"})
    assert d.reason == "audit_unavailable"


def test_find_current_mandate_skips_revoked_and_expired(home):
    old, _ = issue_mandate(home, example_policy(), ttl="1h", now=dt.datetime.now(dt.UTC) - dt.timedelta(minutes=5))
    new, new_path = issue_mandate(home, example_policy(), ttl="1h")
    assert find_current_mandate(home, "claude-code", "demo-fs") == new_path
    revoke(home, new["mandate_id"])
    assert find_current_mandate(home, "claude-code", "demo-fs").stem == old["mandate_id"]


def test_log_chain_and_tamper_detection(home):
    log = DecisionLog(home.audit_path)
    for i in range(5):
        log.append({"event": "tool_call", "tool": f"t{i}", "decision": "deny"})
    assert log.verify()[0] == 5
    lines = home.audit_path.read_text().splitlines()

    def check(new_lines):
        home.audit_path.write_text("\n".join(new_lines) + "\n")
        with pytest.raises(AuditError):
            DecisionLog(home.audit_path).verify()

    edited = json.loads(lines[2])
    edited["decision"] = "allow"
    check([*lines[:2], json.dumps(edited), *lines[3:]])  # edited record
    check(lines[:2] + lines[3:])  # deleted record
    check([lines[1], lines[0], *lines[2:]])  # reordered
    check([*lines, "{garbage"])  # corrupt tail
    home.audit_path.write_text("\n".join(lines) + "\n")
    assert DecisionLog(home.audit_path).verify()[0] == 5


def test_log_never_contains_raw_arguments_or_secrets(home):
    a = _authorizer(home)
    secret = "AKIAABCDEFGHIJKLMNOP"
    a.authorize_tool_call("write_file", {"path": "notes/TODO.md", "content": f"key={secret} body-canary"})
    a.authorize_tool_call("read_file", {"path": f"token={secret}"})
    raw = home.audit_path.read_text()
    assert secret not in raw and "body-canary" not in raw
    rec = [r for r in DecisionLog(home.audit_path).records() if r.get("event") == "authorization"]
    assert rec[0]["constrained_values"] == {"path": "notes/TODO.md"}
    assert rec[0]["argument_names"] == ["content", "path"]
    assert rec[1]["constrained_values"]["path"]["redacted"] is True


@pytest.mark.parametrize(
    "value,redacted",
    [
        ("README.md", False),
        ("ghp_" + "a" * 36, True),
        ("x" * 500, True),
        ("-----BEGIN RSA PRIVATE KEY-----", True),
        (5, False),
        ({"a": 1}, True),
    ],
)
def test_redaction(value, redacted):
    out = redact_value(value)
    assert (isinstance(out, dict) and out.get("redacted") is True) == redacted


def test_reinit_after_lost_revocation_state_revokes_existing_mandates(home):
    a, _ = issue_mandate(home, example_policy())
    b, _ = issue_mandate(home, example_policy())
    revoke(home, a["mandate_id"])
    home.revocations_path.unlink()
    actions = home.initialize()
    assert any("every mandate issued at or before" in x for x in actions)
    store = RevocationStore(home.revocations_path)
    assert store.is_revoked(a["mandate_id"]) and store.is_revoked(b["mandate_id"])
