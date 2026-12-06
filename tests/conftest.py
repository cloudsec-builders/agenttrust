import json
import os
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
SERVERS = ROOT / "tests" / "servers"
sys.path.insert(0, str(SRC))

from agenttrust.config import Home  # noqa: E402
from agenttrust.integrations.clients import serve_argv  # noqa: E402
from agenttrust.mcp.client import StdioMcpClient  # noqa: E402
from agenttrust.ops import issue_mandate  # noqa: E402


def subprocess_env(extra=None):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env.update(extra or {})
    return env


def cli(*args, home=None, check=False):
    import subprocess

    argv = [sys.executable, "-m", "agenttrust"]
    if home is not None:
        argv += ["--home", str(home.root)]
    proc = subprocess.run(
        argv + [str(a) for a in args], capture_output=True, text=True, env=subprocess_env(), timeout=60
    )
    if check and proc.returncode != 0:
        raise AssertionError(f"{args} failed ({proc.returncode}): {proc.stdout}\n{proc.stderr}")
    return proc


def recorder_policy(rules=None, agent="claude-code", server="rec"):
    return {
        "subject": {"agent": agent},
        "server": server,
        "purpose": "test",
        "rules": rules
        or [
            {"effect": "allow", "tool": "echo", "arguments": {"msg": {"one_of": ["hi", "hello"]}}},
            *[
                {"effect": "allow", "tool": t}
                for t in (
                    "env_dump",
                    "ask_sampling",
                    "ask_roots",
                    "ask_elicitation",
                    "unsolicited",
                    "crash",
                    "slow",
                    "wait_gate",
                    "need_input",
                    "make_task",
                    "task_only",
                )
            ],
        ],
    }


@pytest.fixture
def home(tmp_path):
    h = Home(tmp_path / "home")
    h.initialize(principal="local:test")
    return h


@pytest.fixture
def recorder(home, tmp_path):
    """Register the recorder server; returns the path of its message log."""
    log = tmp_path / "received.jsonl"
    log.touch()
    home.add_server("rec", sys.executable, [str(SERVERS / "recorder_server.py"), str(log)])
    return log


@pytest.fixture
def proxy(home, recorder):
    """Factory: start a proxied client session for a policy."""
    started = []

    def start(policy=None, ttl="10m", agent="claude-code", server="rec", mandate_id=None, env=None):
        if mandate_id is None:
            signed, _ = issue_mandate(home, policy or recorder_policy(), ttl=ttl)
            mandate_id = signed["mandate_id"]
        client = StdioMcpClient(serve_argv(home, server, agent, mandate_id), env=subprocess_env(env), timeout=15)
        client.start()
        started.append(client)
        return client

    yield start
    for c in started:
        c.close()


def received(log: pathlib.Path):
    return [json.loads(line) for line in log.read_text().splitlines() if line.strip()]


class InProcessProxy:
    """Run McpProxy in a thread over OS pipes so tests can hook its internals.

    The downstream recorder server is a real subprocess.
    """

    def __init__(self, home, mandate_id, *, agent="claude-code", server="rec", env=None):
        import queue
        import threading

        from agenttrust.mcp.jsonrpc import LineWriter, decode, iter_lines
        from agenttrust.mcp.proxy import McpProxy
        from agenttrust.service import Authorizer, TrustedContext

        self.authorizer = Authorizer.from_home(home, home.mandate_path(mandate_id), TrustedContext(agent, server))
        profile = home.server(server)
        proc_env = profile.process_env()
        proc_env.update(env or {})
        c2p_r, c2p_w = os.pipe()
        p2c_r, p2c_w = os.pipe()
        self.proxy = McpProxy(
            self.authorizer,
            [profile.command, *profile.args],
            env=proc_env,
            client_in=os.fdopen(c2p_r, "rb", buffering=0),
            client_out=os.fdopen(p2c_w, "wb", buffering=0),
        )
        self._writer = LineWriter(os.fdopen(c2p_w, "wb", buffering=0))
        self._reader = os.fdopen(p2c_r, "rb", buffering=0)
        self.messages = queue.Queue()
        self.thread = threading.Thread(target=self.proxy.run, daemon=True)
        self.thread.start()

        def pump():
            for line in iter_lines(self._reader):
                self.messages.put(decode(line))

        threading.Thread(target=pump, daemon=True).start()
        self._next = 0
        self._stash = []

    def send(self, msg):
        self._writer.send(msg)

    def request(self, method, params=None, timeout=10):
        self._next += 1
        rid = f"r{self._next}"
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        return self.wait_for(rid, timeout)

    def wait_for(self, rid, timeout=10):
        import queue
        import time

        for m in list(self._stash):
            if m.get("id") == rid and "method" not in m:
                self._stash.remove(m)
                return m
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(f"no response for {rid}")
            try:
                msg = self.messages.get(timeout=remaining)
            except queue.Empty:
                continue
            if msg.get("id") == rid and "method" not in msg:
                return msg
            self._stash.append(msg)

    def client_saw(self, predicate):
        import queue

        while True:
            try:
                self._stash.append(self.messages.get_nowait())
            except queue.Empty:
                break
        return [m for m in self._stash if predicate(m)]

    def initialize(self):
        r = self.request(
            "initialize",
            {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
        )
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return r

    def close(self):
        self._writer.close()
        self.thread.join(timeout=10)


@pytest.fixture
def inproc(home, recorder):
    started = []

    def start(policy=None, ttl="10m", env=None):
        signed, _ = issue_mandate(home, policy or recorder_policy(), ttl=ttl)
        p = InProcessProxy(home, signed["mandate_id"], env=env)
        started.append(p)
        return p

    yield start
    for p in started:
        p.close()


def wait_until(predicate, timeout=10):
    import time

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    raise AssertionError("condition not met in time")


def log_records(home):
    from agenttrust.audit import DecisionLog

    return list(DecisionLog(home.audit_path).records())


@pytest.fixture
def fake_github(tmp_path):
    """Local stand-in for the GitHub App token API. Verifies the app JWT, records requests."""
    import base64
    import http.server
    import threading

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_file = tmp_path / "github-app.pem"
    key_file.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    requests = []

    def b64d(s):
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _record(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            auth = self.headers.get("Authorization", "")
            requests.append(
                {"method": self.command, "path": self.path, "auth": auth, "body": json.loads(body) if body else None}
            )
            return auth.removeprefix("Bearer ")

        def do_POST(self):
            jwt = self._record()
            header, payload, sig = jwt.split(".")
            key.public_key().verify(b64d(sig), f"{header}.{payload}".encode(), padding.PKCS1v15(), hashes.SHA256())
            requests[-1]["jwt"] = json.loads(b64d(payload))
            out = json.dumps({"token": f"ghs_synthetic{len(requests)}", "expires_at": "2030-01-01T00:00:00Z"})
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(out.encode())

        def do_DELETE(self):
            self._record()
            self.send_response(204)
            self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    spec = {
        "type": "github_app",
        "app_id": 42,
        "installation_id": 7,
        "private_key_file": str(key_file),
        "repositories": ["demo", "docs"],
        "permissions": {"contents": "write", "issues": "read"},
        "api_url": f"http://127.0.0.1:{server.server_port}",
    }
    yield spec, requests
    server.shutdown()
