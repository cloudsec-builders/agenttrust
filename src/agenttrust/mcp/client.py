"""Minimal synchronous MCP stdio client used by the demo and the tests.

It speaks the handshake-era lifecycle (``initialize``). For interoperability
with the official MCP SDK see tests/test_sdk_interop.py.
"""

from __future__ import annotations

import itertools
import queue
import subprocess
import threading
from typing import Any

from .jsonrpc import FramingError, LineWriter, decode, error_response, iter_lines

DEFAULT_PROTOCOL_VERSION = "2025-11-25"


class McpClientError(Exception):
    pass


class StdioMcpClient:
    def __init__(
        self, argv: list[str], *, env: dict[str, str] | None = None, cwd: str | None = None, timeout: float = 15.0
    ):
        self.argv = argv
        self.env = env
        self.cwd = cwd
        self.timeout = timeout
        self._ids = itertools.count(1)
        self._responses: dict[Any, queue.Queue[dict[str, Any]]] = {}
        self._lock = threading.Lock()
        self.stderr_lines: list[str] = []
        self.notifications: list[dict[str, Any]] = []
        self.proc: subprocess.Popen[bytes] | None = None
        self.server_info: dict[str, Any] | None = None

    def __enter__(self) -> StdioMcpClient:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def start(self) -> None:
        self.proc = subprocess.Popen(
            self.argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self.env,
            cwd=self.cwd,
            bufsize=0,
        )
        assert self.proc.stdin and self.proc.stdout and self.proc.stderr
        self._writer = LineWriter(self.proc.stdin)
        threading.Thread(target=self._read_loop, daemon=True).start()
        threading.Thread(target=self._stderr_loop, daemon=True).start()

    def _read_loop(self) -> None:
        assert self.proc and self.proc.stdout
        for item in iter_lines(self.proc.stdout):
            if isinstance(item, FramingError):
                continue
            try:
                msg = decode(item)
            except FramingError:
                continue
            if not isinstance(msg, dict):
                continue
            if "method" in msg and "id" in msg:
                # Server -> client request: this client offers no capabilities.
                self._writer.send(error_response(msg["id"], -32601, "not supported by test client"))
            elif "method" in msg:
                self.notifications.append(msg)
            else:
                with self._lock:
                    q = self._responses.get(msg.get("id"))
                if q is not None:
                    q.put(msg)
        with self._lock:
            for q in self._responses.values():
                q.put({"error": {"code": -32000, "message": "connection closed"}})

    def _stderr_loop(self) -> None:
        assert self.proc and self.proc.stderr
        for line in iter(self.proc.stderr.readline, b""):
            self.stderr_lines.append(line.decode("utf-8", "replace").rstrip())

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        req_id = next(self._ids)
        q: queue.Queue[dict[str, Any]] = queue.Queue()
        with self._lock:
            self._responses[req_id] = q
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        if not self._writer.send(msg):
            raise McpClientError("connection closed")
        try:
            return q.get(timeout=self.timeout)
        except queue.Empty as exc:
            raise McpClientError(f"timeout waiting for {method}") from exc
        finally:
            with self._lock:
                self._responses.pop(req_id, None)

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._writer.send(msg)

    def send_raw(self, message: Any) -> None:
        self._writer.send(message)

    def initialize(self, protocol_version: str = DEFAULT_PROTOCOL_VERSION) -> dict[str, Any]:
        resp = self.request(
            "initialize",
            {
                "protocolVersion": protocol_version,
                "capabilities": {"sampling": {}, "roots": {"listChanged": False}},
                "clientInfo": {"name": "agenttrust-test-client", "version": "1"},
            },
        )
        if "error" in resp:
            raise McpClientError(f"initialize failed: {resp['error']}")
        self.server_info = resp["result"]
        self.notify("notifications/initialized")
        return resp["result"]

    def list_tools(self) -> list[dict[str, Any]]:
        resp = self.request("tools/list", {})
        if "error" in resp:
            raise McpClientError(f"tools/list failed: {resp['error']}")
        return resp["result"]["tools"]

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        """Return the raw JSON-RPC response (result or error)."""
        return self.request("tools/call", {"name": name, "arguments": arguments or {}})

    def close(self) -> int | None:
        if not self.proc:
            return None
        self._writer.close()
        try:
            return self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            return self.proc.wait()


def result_text(response: dict[str, Any]) -> str:
    result = response.get("result") or {}
    return "\n".join(c.get("text", "") for c in result.get("content", []) if isinstance(c, dict))


def is_denied(response: dict[str, Any]) -> bool:
    """True when the call did not succeed (error or isError result)."""
    if "error" in response:
        return True
    return bool((response.get("result") or {}).get("isError"))
