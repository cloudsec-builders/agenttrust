"""B3: issuer scopes, audience binding, key-less broker homes."""

import datetime as dt

import pytest

from agenttrust.config import Home
from agenttrust.errors import ConfigError, SignatureError
from agenttrust.issuers import trust_issuer
from agenttrust.ops import example_policy, issue_mandate
from agenttrust.service import load_verified_mandate

SCOPE = {"principal": "local:test", "agents": ["claude-code"], "servers": ["demo-fs"], "max_ttl": "2h"}


def load(home, path, **kw):
    return load_verified_mandate(path, home.trusted_keys_dir, **kw)


def test_scope_enforced_when_present(home):
    _, ok = issue_mandate(home, example_policy())
    trust_issuer(home.root, home.public_key_path.read_bytes(), SCOPE)
    assert load(home, ok, require_scope=True)
    _, other = issue_mandate(home, example_policy(agent="codex"))
    with pytest.raises(SignatureError, match="agent"):
        load(home, other)  # scope applies even without require_scope once it exists


def test_unscoped_key_refused_when_required(home):
    _, path = issue_mandate(home, example_policy())
    assert load(home, path)  # serve mode: no scope, accepted
    with pytest.raises(SignatureError, match="no issuer scope"):
        load(home, path, require_scope=True)


def test_scope_not_after(home):
    past = (dt.datetime.now(dt.UTC) - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    trust_issuer(home.root, home.public_key_path.read_bytes(), {**SCOPE, "not_after": past})
    _, path = issue_mandate(home, example_policy())
    with pytest.raises(SignatureError, match="expired"):
        load(home, path)


def test_audience(home):
    _, bound = issue_mandate(home, example_policy(), audience=home.instance_id())
    assert load(home, bound, audience=home.instance_id()).audience == home.instance_id()
    _, unbound = issue_mandate(home, example_policy())
    with pytest.raises(SignatureError, match="audience"):
        load(home, unbound, audience=home.instance_id())


@pytest.mark.parametrize(
    "scope",
    [
        {**SCOPE, "agents": []},
        {**SCOPE, "max_ttl": "forever"},
        {**SCOPE, "extra": 1},
        {k: v for k, v in SCOPE.items() if k != "principal"},
    ],
)
def test_invalid_scope_rejected_before_writing(home, scope):
    with pytest.raises(ConfigError):
        trust_issuer(home.root, home.public_key_path.read_bytes(), scope)
    assert not (home.root / "issuers.json").exists()


def test_trust_rejects_non_key(home):
    with pytest.raises(ConfigError):
        trust_issuer(home.root, b"not a key", SCOPE)


def test_keyless_home(tmp_path):
    h = Home(tmp_path / "broker")
    h.initialize(issuer_key=False)
    assert not h.private_key_path.exists()
    h.initialize()  # a later plain init must not create a key
    assert not h.private_key_path.exists()
    assert h.instance_id().startswith("brk_")
    k = Home(tmp_path / "withkey")
    k.initialize()
    with pytest.raises(ConfigError, match="remove it"):
        k.initialize(issuer_key=False)
