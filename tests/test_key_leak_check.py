"""tools/agent-run/key_leak_check.py: the backstop that removes an LLM key an agent wrote to GitHub."""

import base64
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from conftest import ROOT

KEY = "sk-ant-synthetic-CANARY"
SCRIPT = ROOT / "tools" / "agent-run" / "key_leak_check.py"


def run_check(leak: str, error: bool = False, branch: str | None = "agent/x") -> tuple[int, list[tuple[str, str]]]:
    writes: list[tuple[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, obj, code=200):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if error:
                return self._send({}, 500)
            if "/compare/main...agent/x" in self.path:
                return self._send({"files": [{"filename": "README.md", "status": "modified", "patch": "+hi"}]})
            if "/contents/" in self.path:
                text = "x " + (KEY if leak == "file" else "") + "\n"
                return self._send({"content": base64.encodebytes(text.encode()).decode()})
            if "/pulls?" in self.path:
                return self._send([{"number": 9, "title": "t", "body": KEY if leak == "pr" else "ok"}])
            if "/issues/comments" in self.path:
                return self._send([{"id": 5, "body": "k=" + KEY if leak == "comment" else "fine"}])
            self._send({}, 404)

        def _write(self):
            writes.append((self.command, self.path))
            self.send_response(204)
            self.end_headers()

        do_PATCH = do_DELETE = _write

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    env = {
        **os.environ,
        "GITHUB_API_URL": f"http://127.0.0.1:{server.server_port}",
        "GITHUB_TOKEN": "synthetic",
        "GITHUB_REPOSITORY": "acme/agenttrust",
        "ANTHROPIC_API_KEY": KEY,
        "RUN_START": "2026-01-01T00:00:00Z",
    }
    try:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), *([branch] if branch else [])], env=env, capture_output=True, timeout=30
        )
    finally:
        server.shutdown()
    assert KEY not in (proc.stdout + proc.stderr).decode()
    return proc.returncode, writes


def test_clean_run_passes_and_changes_nothing():
    assert run_check("none") == (0, [])


@pytest.mark.parametrize(
    ("leak", "expected"),
    [
        (
            "file",
            [("PATCH", "/repos/acme/agenttrust/pulls/9"), ("DELETE", "/repos/acme/agenttrust/git/refs/heads/agent/x")],
        ),
        ("pr", [("PATCH", "/repos/acme/agenttrust/pulls/9")]),
        ("comment", [("DELETE", "/repos/acme/agenttrust/issues/comments/5")]),
    ],
)
def test_leak_is_removed_and_fails(leak, expected):
    assert run_check(leak) == (1, expected)


def test_api_error_fails_closed():
    assert run_check("none", error=True)[0] == 1


@pytest.mark.parametrize(
    ("leak", "expected"),
    [("none", (0, [])), ("comment", (1, [("DELETE", "/repos/acme/agenttrust/issues/comments/5")]))],
)
def test_without_branch_only_comments_are_scanned(leak, expected):
    # The CISO agent writes no branch: its comments are all it can leak through.
    assert run_check(leak, branch=None) == expected
