"""tools/agent-run/llm_key_proxy.py: the agent gets LLM access without ever holding the key."""

import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar

import pytest

from conftest import ROOT

KEY = "sk-ant-synthetic-REALKEY"
SCRIPT = ROOT / "tools" / "agent-run" / "llm_key_proxy.py"


class Upstream(BaseHTTPRequestHandler):
    seen: ClassVar[list[dict]] = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        Upstream.seen.append(
            {"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body}
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        for i in range(3):  # streamed, no Content-Length: the proxy must relay until close
            self.wfile.write(f"data: {i}\n\n".encode())
            self.wfile.flush()

    do_GET = do_POST


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(params=["env", "file"])
def proxy(request, tmp_path):
    Upstream.seen = []
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    port = free_port()
    env = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_API_KEY"}
    env["LLM_UPSTREAM"] = f"http://127.0.0.1:{upstream.server_port}"
    if request.param == "env":
        env["ANTHROPIC_API_KEY"] = KEY
    else:
        (tmp_path / "key").write_text(KEY + "\n")
        env["LLM_KEY_FILE"] = str(tmp_path / "key")
    proc = subprocess.Popen([sys.executable, str(SCRIPT), str(port)], env=env, stderr=subprocess.PIPE)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.1).close()
            break
        except OSError:
            time.sleep(0.05)
    yield port
    proc.terminate()
    stderr = proc.communicate(timeout=10)[1].decode()
    upstream.shutdown()
    assert KEY not in stderr


def request(port, method, path, headers=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    return resp.status, dict(resp.getheaders()), data


def test_injects_key_and_drops_client_credentials(proxy):
    body = json.dumps({"model": "m", "messages": []}).encode()
    status, headers, data = request(
        proxy,
        "POST",
        "/v1/messages",
        {
            "x-api-key": "placeholder",
            "authorization": "Bearer stolen",
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
            "cookie": "c=1",
        },
        body,
    )
    assert status == 200
    assert data == b"data: 0\n\ndata: 1\n\ndata: 2\n\n"
    assert KEY.encode() not in data and KEY not in json.dumps(headers)
    [seen] = Upstream.seen
    assert seen["path"] == "/v1/messages" and seen["body"] == body
    assert seen["headers"]["x-api-key"] == KEY
    assert seen["headers"]["anthropic-version"] == "2023-06-01"
    assert "authorization" not in seen["headers"] and "cookie" not in seen["headers"]


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/v2/messages",
        "/v1/files",
        "/v1/messagesX",
        "/v1/messages/../files",
        "/v1/messages\\x",
        "http://evil/v1/messages",
    ],
)
def test_refuses_other_paths(proxy, path):
    assert request(proxy, "POST", path, body=b"{}")[0] == 403
    assert Upstream.seen == []


def test_refuses_chunked_and_oversized_requests(proxy):
    conn = http.client.HTTPConnection("127.0.0.1", proxy, timeout=10)
    conn.request("POST", "/v1/messages", body=iter([b"{}"]), encode_chunked=True)
    assert conn.getresponse().status == 411
    conn.close()
    assert request(proxy, "POST", "/v1/messages", {"Content-Length": str(64 * 1024 * 1024)})[0] == 413
    assert Upstream.seen == []


def test_refuses_to_start_without_key_or_with_plain_http_upstream():
    env = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_API_KEY"}
    assert subprocess.run([sys.executable, str(SCRIPT), "1"], env=env, capture_output=True).returncode != 0
    env = {**env, "ANTHROPIC_API_KEY": KEY, "LLM_UPSTREAM": "http://example.com"}
    assert subprocess.run([sys.executable, str(SCRIPT), "1"], env=env, capture_output=True).returncode != 0
