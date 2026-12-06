"""Broker (B1): kernel-authenticated identity over a Unix socket, same-user tests.

Cross-user isolation (separate OS users) is tested by
tools/boundary-checks/broker_isolation.sh in CI.
"""

import hashlib
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time

import pytest

from agenttrust.broker import BrokerError, ClientGrant, peer_credentials, select_identity, serve_socket
from agenttrust.config import Home
from agenttrust.errors import ConfigError
from agenttrust.issuers import trust_issuer
from agenttrust.mcp.client import StdioMcpClient, is_denied, result_text
from agenttrust.ops import issue_mandate
from conftest import log_records, recorder_policy, subprocess_env

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix sockets and peer credentials")
ME = os.getuid() if hasattr(os, "getuid") else -1


@pytest.fixture
def sock_dir():
    # AF_UNIX paths are limited to ~104 bytes; pytest's tmp_path is too long on macOS.
    d = tempfile.mkdtemp(prefix="at-", dir="/tmp" if os.path.isdir("/tmp") else None)
    yield d
    shutil.rmtree(d, ignore_errors=True)


def grants_toml(home, *clients):
    lines = []
    for uid, agent, servers in clients:
        lines += ["[[clients]]", f"uid = {uid}", f'agent = "{agent}"', f"servers = {json.dumps(servers)}", ""]
    (home.root / "broker.toml").write_text("\n".join(lines))


@pytest.fixture
def broker(home, recorder, sock_dir):
    """Start a broker in a thread; returns its socket path."""

    def start(*clients):
        grants_toml(home, *clients)
        path = tempfile.mktemp(suffix=".sock", dir=sock_dir)  # one path per broker: never reach an older one
        threading.Thread(target=serve_socket, args=(home, __import__("pathlib").Path(path)), daemon=True).start()
        for _ in range(200):
            if os.path.exists(path):
                return path
            time.sleep(0.01)
        raise AssertionError("broker did not start")

    return start


SCOPE = {"principal": "local:test", "agents": ["claude-code"], "servers": ["rec"], "max_ttl": "1h"}


def broker_mandate(home, policy=None, audience="self", ttl="10m"):
    """Issue a mandate the B3 way: scoped issuer key, bound to the broker instance."""
    if not (home.root / "issuers.json").exists():
        trust_issuer(home.root, home.public_key_path.read_bytes(), SCOPE)
    return issue_mandate(
        home, policy or recorder_policy(), ttl=ttl, audience=home.instance_id() if audience == "self" else audience
    )[0]


def shim(path, server="rec", agent=None):
    argv = [sys.executable, "-m", "agenttrust", "connect", "--socket", path, "--server", server]
    if agent:
        argv += ["--agent", agent]
    return StdioMcpClient(argv, env=subprocess_env())


def test_peer_credentials_come_from_the_kernel():
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with a, b:
        assert peer_credentials(a) == (ME, os.getpid())


@pytest.mark.parametrize(
    "server,agent,expected",
    [
        ("rec", None, "claude-code"),
        ("rec", "claude-code", "claude-code"),
        ("other", "codex", "codex"),
    ],
)
def test_select_identity_narrows(server, agent, expected):
    grants = [ClientGrant(7, "claude-code", frozenset({"rec"})), ClientGrant(7, "codex", frozenset({"other"}))]
    assert select_identity(grants, 7, server, agent) == expected


@pytest.mark.parametrize(
    "uid,server,agent,message",
    [
        (8, "rec", None, "not mapped"),
        (7, "rec", "admin", "not mapped to uid"),
        (7, "nope", None, "not allowed"),
        (7, "rec", "codex", "not allowed"),
        (7, 5, None, "hello"),
    ],
)
def test_select_identity_refuses(uid, server, agent, message):
    grants = [ClientGrant(7, "claude-code", frozenset({"rec"})), ClientGrant(7, "codex", frozenset({"other"}))]
    with pytest.raises(BrokerError, match=message):
        select_identity(grants, uid, server, agent)


def test_ambiguous_identity_requires_selection():
    grants = [ClientGrant(7, "a", frozenset({"rec"})), ClientGrant(7, "b", frozenset({"rec"}))]
    with pytest.raises(BrokerError, match="several agents"):
        select_identity(grants, 7, "rec", None)
    assert select_identity(grants, 7, "rec", "b") == "b"


def test_session_through_broker(home, broker):
    broker_mandate(home)
    path = broker((ME, "claude-code", ["rec"]))
    with shim(path) as c:
        c.initialize()
        assert not is_denied(c.call_tool("echo", {"msg": "hi"}))
        r = c.call_tool("echo", {"msg": "rm -rf /"})
        assert is_denied(r) and "argument_not_permitted" in result_text(r)
    client = [r for r in log_records(home) if r.get("event") == "broker_client"]
    assert client and client[-1]["peer_uid"] == ME and client[-1]["agent"] == "claude-code"


@pytest.mark.parametrize(
    "clients,server,agent,message",
    [
        ([(ME + 1, "claude-code", ["rec"])], "rec", None, "not mapped"),
        ([(ME, "claude-code", ["rec"])], "rec", "codex", "not mapped to uid"),
        ([(ME, "claude-code", ["other"])], "rec", None, "not allowed"),
    ],
)
def test_broker_refuses(home, broker, clients, server, agent, message):
    broker_mandate(home)
    path = broker(*clients)
    c = shim(path, server, agent)
    c.start()
    assert c.proc.wait(timeout=10) == 1
    c.close()
    assert any(message in line for line in c.stderr_lines)
    assert log_records(home)[-1]["event"] == "broker_refused"


@pytest.mark.parametrize(
    "hello",
    [b'{"server": "rec", "uid": 0}\n', b'{"server": "rec", "agent": "claude-code", "agent": "x"}\n', b"garbage\n"],
)
def test_spoofed_or_malformed_hello_refused(home, broker, hello):
    broker_mandate(home)
    path = broker((ME, "claude-code", ["rec"]))
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(path)
        s.sendall(hello)
        reply = json.loads(s.makefile("rb").readline())
    assert "error" in reply and "ok" not in reply


def test_no_active_mandate_refused(home, broker):
    path = broker((ME, "claude-code", ["rec"]))
    c = shim(path)
    c.start()
    assert c.proc.wait(timeout=10) == 1
    c.close()
    assert any("no active mandate" in line for line in c.stderr_lines)


def test_broker_needs_mapping_and_refuses_non_socket_path(home, sock_dir):
    import pathlib

    with pytest.raises(ConfigError):
        serve_socket(home, pathlib.Path(sock_dir) / "a.sock")
    grants_toml(home, (ME, "claude-code", ["rec"]))
    blocker = pathlib.Path(sock_dir) / "file"
    blocker.write_text("x")
    with pytest.raises(BrokerError, match="not a socket"):
        serve_socket(home, blocker)


# ----------------------------------------------------------------- B3


def remote(path, request):
    from agenttrust.broker import remote as _remote

    return _remote(path, request)


@pytest.fixture
def human(tmp_path):
    """A separate issuer home (the human), whose key the broker trusts with a scope."""
    h = Home(tmp_path / "human")
    h.initialize(principal="human:alice")
    return h


def trust_human(home, human, **overrides):
    trust_issuer(home.root, human.public_key_path.read_bytes(), {**SCOPE, "principal": "human:alice", **overrides})


def test_unscoped_or_unbound_mandates_not_used_by_broker(home, broker):
    issue_mandate(home, recorder_policy())  # B1-style: no scope, no audience
    path = broker((ME, "claude-code", ["rec"]))
    c = shim(path)
    c.start()
    assert c.proc.wait(timeout=10) == 1
    c.close()
    assert any("no active mandate" in line for line in c.stderr_lines)


def test_info_returns_instance_id(home, broker):
    path = broker((ME, "claude-code", ["rec"]))
    assert remote(path, {"op": "info"}) == {"ok": True, "instance_id": home.instance_id()}


def test_submit_accepts_scoped_bound_mandate_and_session_works(home, human, broker):
    trust_human(home, human)
    path = broker((ME, "claude-code", ["rec"]))
    signed, _ = issue_mandate(human, recorder_policy(), audience=home.instance_id())
    reply = remote(path, {"op": "submit", "mandate": signed})
    assert reply["ok"] and reply["mandate_id"] == signed["mandate_id"]
    assert remote(path, {"op": "submit", "mandate": signed})["ok"]  # identical resubmit is fine
    with shim(path) as c:
        c.initialize()
        assert not is_denied(c.call_tool("echo", {"msg": "hi"}))


@pytest.mark.parametrize(
    "case,message",
    [
        ("unsigned", "not signed"),
        ("untrusted", "untrusted key"),
        ("other_server", "does not cover server"),
        ("too_long", "max_ttl"),
        ("wrong_audience", "is not this broker"),
        ("no_audience", "is not this broker"),
        ("tampered", "signature is invalid"),
        ("principal", "does not match"),
    ],
)
def test_submit_refuses(home, human, broker, tmp_path, case, message):
    trust_human(home, human)
    path = broker((ME, "claude-code", ["rec"]))
    policy, audience, ttl, issuer = recorder_policy(), home.instance_id(), "10m", human
    if case == "untrusted":
        issuer = Home(tmp_path / "rogue")
        issuer.initialize(principal="human:alice")
    if case == "other_server":
        policy = recorder_policy(server="other")
    if case == "too_long":
        ttl = "2h"
    if case == "wrong_audience":
        audience = "brk_someone-else"
    if case == "no_audience":
        audience = None
    if case == "principal":
        trust_human(home, human, principal="human:bob")
    signed, _ = issue_mandate(issuer, policy, ttl=ttl, audience=audience)
    if case == "unsigned":
        del signed["signature"]
    if case == "tampered":
        signed["rules"].append({"effect": "allow", "tool": "hidden_admin"})
    reply = remote(path, {"op": "submit", "mandate": signed})
    assert "ok" not in reply and message in reply["error"]
    assert not home.mandate_path(signed["mandate_id"]).exists()


def test_submit_never_overwrites(home, human, broker, tmp_path):
    trust_human(home, human)
    path = broker((ME, "claude-code", ["rec"]))
    signed, _ = issue_mandate(human, recorder_policy(), audience=home.instance_id())
    assert remote(path, {"op": "submit", "mandate": signed})["ok"]
    # A second trusted, scoped issuer signs a different mandate reusing the same id.
    other_issuer = Home(tmp_path / "bob")
    other_issuer.initialize(principal="human:bob")
    trust_issuer(home.root, other_issuer.public_key_path.read_bytes(), {**SCOPE, "principal": "human:bob"})
    other, _ = issue_mandate(
        other_issuer, recorder_policy(), audience=home.instance_id(), mandate_id=signed["mandate_id"]
    )
    reply = remote(path, {"op": "submit", "mandate": other})
    assert "already exists" in reply["error"]
    assert json.loads(home.mandate_path(signed["mandate_id"]).read_text()) == signed


def test_revoke_over_socket_is_append_only(home, broker):
    m = broker_mandate(home)
    path = broker((ME, "claude-code", ["rec"]))
    assert "unknown operation" in remote(path, {"op": "unrevoke", "mandate_id": m["mandate_id"]})["error"]
    assert remote(path, {"op": "revoke", "mandate_id": m["mandate_id"]})["ok"]
    c = shim(path)
    c.start()
    assert c.proc.wait(timeout=10) == 1
    c.close()
    assert remote(path, {"op": "revoke", "all": True})["ok"]


def test_revoke_refused_for_unauthorized_uid(home, broker):
    m = broker_mandate(home)
    path = broker((ME + 1, "claude-code", ["rec"]))  # my uid is neither a client nor a revoker
    reply = remote(path, {"op": "revoke", "mandate_id": m["mandate_id"]})
    assert "may not revoke" in reply["error"]
    (home.root / "broker.toml").write_text(
        (home.root / "broker.toml").read_text().replace("[[clients]]", f"revokers = [{ME}]\n\n[[clients]]", 1)
    )
    assert remote(path, {"op": "revoke", "mandate_id": m["mandate_id"]})["ok"]


@pytest.mark.parametrize("request_", [{"op": "info", "x": 1}, {"op": "revoke"}, {"op": "submit", "mandate": "x"}])
def test_malformed_ops_refused(home, broker, request_):
    path = broker((ME, "claude-code", ["rec"]))
    assert "error" in remote(path, request_)


def test_remote_tools_snapshot_restricted(home, broker):
    path = broker((ME, "claude-code", ["rec"]))
    tools = remote(path, {"op": "tools", "server": "rec"})["tools"]
    assert "echo" in {t["name"] for t in tools}
    other = broker((ME + 1, "claude-code", ["rec"]))
    assert "may not list" in remote(other, {"op": "tools", "server": "rec"})["error"]


# ----------------------------------------------------------------- B2


@pytest.fixture
def tools_host(tmp_path, sock_dir):
    """A tools home (holds the recorder profile and its credential) served by `agenttrust host`."""
    import pathlib

    from agenttrust.broker import serve_host
    from conftest import SERVERS

    def start(allowed=None, pin=None):
        th = Home(tmp_path / "tools")
        th.initialize(issuer_key=False)
        log = tmp_path / "tools-received.jsonl"
        log.touch()
        th.add_server(
            "rec",
            sys.executable,
            [str(SERVERS / "recorder_server.py"), str(log)],
            env={"TOOLS_TOKEN": "synthetic-tools-credential"},
            pins=pin,
        )
        path = tempfile.mktemp(suffix=".sock", dir=sock_dir)
        threading.Thread(target=serve_host, args=(th, pathlib.Path(path), allowed or {ME}), daemon=True).start()
        for _ in range(200):
            if os.path.exists(path):
                return th, path
            time.sleep(0.01)
        raise AssertionError("tools host did not start")

    return start


def test_host_runs_servers_for_allowed_uid_only(tools_host):
    _, path = tools_host()
    with shim(path) as c:
        c.initialize()
        names = json.loads(result_text(c.call_tool("env_dump", {})))
        assert "TOOLS_TOKEN" in names  # credential injected by the host
    _, other = tools_host(allowed={ME + 1})
    c = shim(other)
    c.start()
    assert c.proc.wait(timeout=10) == 1
    c.close()
    assert any("not allowed to reach the tools host" in line for line in c.stderr_lines)


def test_broker_reaches_servers_only_through_host(home, broker, tools_host):
    _, host_path = tools_host()
    # The broker's profile is just the connect shim: no command, no credential on the broker side.
    home.add_server(
        "rec",
        sys.executable,
        ["-m", "agenttrust", "connect", "--socket", host_path, "--server", "rec"],
        env={"PYTHONPATH": subprocess_env()["PYTHONPATH"]},
    )
    broker_mandate(home)
    path = broker((ME, "claude-code", ["rec"]))
    with shim(path) as c:
        c.initialize()
        assert "TOOLS_TOKEN" in json.loads(result_text(c.call_tool("env_dump", {})))
        assert is_denied(c.call_tool("echo", {"msg": "rm -rf /"}))
    assert "synthetic-tools-credential" not in home.config_path.read_text()


def test_pin_mismatch_refuses_launch(tools_host, tmp_path):
    from conftest import SERVERS

    copy = tmp_path / "recorder_copy.py"
    copy.write_bytes((SERVERS / "recorder_server.py").read_bytes())
    _, path = tools_host(pin=[str(copy)])
    with shim(path) as c:
        c.initialize()  # pinned file unchanged: launches
    with open(copy, "a") as fh:
        fh.write("\n# tampered\n")
    c = shim(path)
    c.start()
    assert c.proc.wait(timeout=10) == 1
    c.close()
    assert any("changed; refusing to launch" in line for line in c.stderr_lines)


def test_pins_stored_and_validated(home, tmp_path):
    from agenttrust.errors import ConfigError

    f = tmp_path / "server.bin"
    f.write_bytes(b"synthetic")
    home.add_server("p", "/bin/true", [], pins=[str(f)])
    prof = home.server("p")
    assert prof.pins == {str(f.resolve()): hashlib.sha256(b"synthetic").hexdigest()}
    assert prof.argv() == ["/bin/true"]
    f.write_bytes(b"other")
    with pytest.raises(ConfigError, match="changed"):
        prof.argv()
    home.config_path.write_text(home.config_path.read_text().replace(prof.pins[str(f.resolve())], "short"))
    with pytest.raises(ConfigError, match="pins"):
        home.server("p")


def test_session_scope_reaches_tools_host_and_token_is_revoked(home, broker, tools_host, fake_github):
    from agenttrust.credentials import save_spec

    spec, requests = fake_github
    th, host_path = tools_host()
    save_spec(th.root, "rec", spec)
    home.add_server(
        "rec",
        sys.executable,
        ["-m", "agenttrust", "connect", "--socket", host_path, "--server", "rec"],
        env={"PYTHONPATH": subprocess_env()["PYTHONPATH"]},
    )
    broker_mandate(home, policy={**recorder_policy(), "credential_scope": {"github": {"repositories": ["docs"]}}})
    path = broker((ME, "claude-code", ["rec"]))
    with shim(path) as c:
        c.initialize()
        assert "GITHUB_TOKEN" in json.loads(result_text(c.call_tool("env_dump", {})))
    assert requests[0]["body"]["repositories"] == ["docs"]  # the mandate's scope crossed broker -> host
    for _ in range(100):
        if any(r["method"] == "DELETE" for r in requests):
            break
        time.sleep(0.05)
    assert requests[-1]["method"] == "DELETE"
    assert "ghs_synthetic" not in home.config_path.read_text()


def test_agent_cannot_send_session_to_broker(home, broker):
    broker_mandate(home)
    path = broker((ME, "claude-code", ["rec"]))
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(path)
        s.sendall(
            json.dumps(
                {
                    "server": "rec",
                    "session": {"mandate_id": "x", "expires_at": "2099-01-01T00:00:00Z", "credential_scope": None},
                }
            ).encode()
            + b"\n"
        )
        assert "error" in json.loads(s.makefile("rb").readline())
