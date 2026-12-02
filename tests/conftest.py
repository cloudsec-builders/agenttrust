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
            {"effect": "allow", "tool": "env_dump"},
            {"effect": "allow", "tool": "ask_sampling"},
            {"effect": "allow", "tool": "unsolicited"},
            {"effect": "allow", "tool": "crash"},
            {"effect": "allow", "tool": "slow"},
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
