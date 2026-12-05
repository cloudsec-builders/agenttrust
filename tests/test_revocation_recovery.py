"""AT-05: revocation state recovery is atomic and fail-closed."""

import json
import subprocess
import sys
import threading

import pytest

from agenttrust import fsutil, revocation
from agenttrust.errors import RevocationError
from agenttrust.ops import example_policy, issue_mandate, revoke
from agenttrust.revocation import RevocationStore
from agenttrust.service import Authorizer, TrustedContext
from conftest import SRC

ARGS = {"path": "README.md"}


def authorizer(home, path):
    return Authorizer.from_home(home, path, TrustedContext("claude-code", "demo-fs"))


def test_recovery_revokes_in_memory_mandate_whose_file_was_deleted(home):
    revoked, revoked_path = issue_mandate(home, example_policy())
    a = authorizer(home, revoked_path)  # a running proxy holds this mandate in memory
    revoke(home, revoked["mandate_id"])
    assert not a.authorize_tool_call("read_file", ARGS).allowed
    # Attacker (or accident) deletes both the revocation state and the mandate file.
    home.revocations_path.unlink()
    revoked_path.unlink()
    assert a.authorize_tool_call("read_file", ARGS).reason == "revocation_state_unavailable"
    home.initialize()
    assert a.authorize_tool_call("read_file", ARGS).reason == "revoked"


def test_recovery_never_publishes_an_intermediate_state(home, monkeypatch):
    m, path = issue_mandate(home, example_policy())
    a = authorizer(home, path)
    revoke(home, m["mandate_id"])
    home.revocations_path.unlink()

    published = []
    real = revocation.atomic_write

    def spy(target, data, **kw):
        # Before publication the state is missing, so authorization must deny.
        assert a.authorize_tool_call("read_file", ARGS).reason == "revocation_state_unavailable"
        doc = json.loads(data)
        published.append(doc)
        real(target, data, **kw)

    monkeypatch.setattr(revocation, "atomic_write", spy)
    home.initialize()
    assert len(published) == 1, "recovery must publish exactly one complete state"
    assert m["mandate_id"] in published[0]["revoked"]
    assert "revoked_issued_before" in published[0]
    assert a.authorize_tool_call("read_file", ARGS).reason == "revoked"


def test_interrupted_recovery_stays_fail_closed_and_can_be_retried(home, monkeypatch):
    _m, path = issue_mandate(home, example_policy())
    a = authorizer(home, path)
    home.revocations_path.unlink()

    def crash(*_a, **_k):
        raise OSError("simulated crash during rename")

    monkeypatch.setattr(fsutil.os, "replace", crash)
    with pytest.raises(OSError):
        home.initialize()
    monkeypatch.undo()
    assert not home.revocations_path.exists()
    assert not list(home.revocations_path.parent.glob(".revocations.json.*")), "temp file left behind"
    assert a.authorize_tool_call("read_file", ARGS).reason == "revocation_state_unavailable"
    home.initialize()
    assert a.authorize_tool_call("read_file", ARGS).reason == "revoked"


def test_concurrent_authorization_during_recovery_never_allows(home, monkeypatch):
    m, path = issue_mandate(home, example_policy())
    a = authorizer(home, path)
    revoke(home, m["mandate_id"])
    home.revocations_path.unlink()

    paused, release = threading.Event(), threading.Event()
    real = revocation.atomic_write

    def slow_publish(target, data, **kw):
        paused.set()
        release.wait(5)
        real(target, data, **kw)

    monkeypatch.setattr(revocation, "atomic_write", slow_publish)
    background, errors = [], []
    stop = threading.Event()

    def hammer():
        while not stop.is_set():
            background.append(a.authorize_tool_call("read_file", ARGS).reason)

    def run_recovery():
        try:
            home.initialize()
        except Exception as exc:  # pragma: no cover - surfaced below
            errors.append(exc)

    worker = threading.Thread(target=hammer)
    recovery = threading.Thread(target=run_recovery)
    worker.start()
    recovery.start()
    assert paused.wait(5)
    # Recovery holds the lock and has not published yet: deterministic window.
    during = [a.authorize_tool_call("read_file", ARGS).reason for _ in range(20)]
    release.set()
    recovery.join(5)
    after = a.authorize_tool_call("read_file", ARGS).reason
    stop.set()
    worker.join(5)
    assert not errors, errors
    assert set(during) == {"revocation_state_unavailable"}
    assert after == "revoked"
    assert background and "explicit_allow" not in background
    assert set(background) <= {"revocation_state_unavailable", "revoked"}


def test_corrupt_state_is_recovered_only_on_request_and_backed_up(home):
    _m, path = issue_mandate(home, example_policy())
    a = authorizer(home, path)
    home.revocations_path.write_text("{ corrupt")
    home.initialize()  # does not touch an existing (even corrupt) file
    assert a.authorize_tool_call("read_file", ARGS).reason == "revocation_state_unavailable"
    actions = home.initialize(recover_revocations=True)
    assert any("recovered" in x for x in actions)
    assert list(home.root.glob("revocations.json.corrupt-*"))
    assert a.authorize_tool_call("read_file", ARGS).reason == "revoked"


def test_brand_new_home_gets_empty_state(tmp_path):
    from agenttrust.config import Home

    h = Home(tmp_path / "fresh")
    h.initialize()
    assert RevocationStore(h.revocations_path).all() == {}
    assert RevocationStore(h.revocations_path).cutoff() is None


def test_existing_home_never_gets_an_empty_state(home):
    # No mandate files at all, but the home already trusted a key: recover conservatively.
    home.revocations_path.unlink()
    home.initialize()
    assert RevocationStore(home.revocations_path).cutoff() is not None


def test_revoke_all_and_new_mandates_after_cutoff(home):
    import datetime as dt

    now = dt.datetime.now(dt.UTC)
    _old, old_path = issue_mandate(home, example_policy(), now=now - dt.timedelta(minutes=2))
    RevocationStore(home.revocations_path).revoke_all_issued_before(now - dt.timedelta(minutes=1))
    assert authorizer(home, old_path).authorize_tool_call("read_file", ARGS).reason == "revoked"
    _new, new_path = issue_mandate(home, example_policy(), now=now)
    assert authorizer(home, new_path).authorize_tool_call("read_file", ARGS).allowed


@pytest.mark.parametrize(
    "doc",
    [
        {"version": 2, "revoked": {}, "revoked_issued_before": "yesterday"},
        {"version": 2, "revoked": {}, "extra": 1},
        {"version": 1, "revoked": {}, "revoked_issued_before": "2026-01-01T00:00:00Z"},
        {"version": 3, "revoked": {}},
    ],
)
def test_malformed_state_rejected(home, doc):
    home.revocations_path.write_text(json.dumps(doc))
    with pytest.raises(RevocationError):
        RevocationStore(home.revocations_path).is_revoked("m")


def test_version1_state_still_readable(home):
    home.revocations_path.write_text(json.dumps({"version": 1, "revoked": {"m1": {}}}))
    store = RevocationStore(home.revocations_path)
    assert store.is_revoked("m1") and not store.is_revoked("m2")


@pytest.mark.skipif(sys.platform == "win32", reason="relies on POSIX flock")
def test_concurrent_revocations_from_processes_are_all_kept(home):
    script = (
        "import sys; sys.path.insert(0, sys.argv[1]);"
        "from agenttrust.revocation import RevocationStore;"
        "import pathlib; s = RevocationStore(pathlib.Path(sys.argv[2]));"
        "[s.revoke(f'{sys.argv[3]}-{i}') for i in range(20)]"
    )
    procs = [
        subprocess.Popen([sys.executable, "-c", script, str(SRC), str(home.revocations_path), f"p{n}"])
        for n in range(4)
    ]
    assert all(p.wait(60) == 0 for p in procs)
    assert len(RevocationStore(home.revocations_path).all()) == 80


def test_rollback_to_an_older_state_is_refused(home):
    store = RevocationStore(home.revocations_path)
    old = home.revocations_path.read_bytes()
    store.revoke("m1")
    assert store.is_revoked("m1")  # this process has now seen the newer sequence
    home.revocations_path.write_bytes(old)  # e.g. an old backup restored
    with pytest.raises(RevocationError, match="rolled back"):
        store.is_revoked("m1")


def test_sequence_increases_on_every_publish(home):
    store = RevocationStore(home.revocations_path)
    seqs = []
    for i in range(3):
        store.revoke(f"m{i}")
        seqs.append(json.loads(home.revocations_path.read_text())["sequence"])
    assert seqs == sorted(seqs) and len(set(seqs)) == 3
