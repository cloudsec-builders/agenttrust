"""AgentTrust MCP enforcement proxy (stdio).

The agent runtime (Claude Code, Codex, ...) launches ``agenttrust serve`` as
its MCP server. The proxy launches the real downstream MCP server as a child
process and relays JSON-RPC messages between them, with these controls:

* ``tools/call`` is authorized against the signed mandate *before* it is
  forwarded. Denied calls never reach the downstream server; the client gets
  a tool result with ``isError: true`` explaining the denial.
* ``tools/list`` results are filtered to the tools the mandate grants.
* Client->server methods are allowlisted. Resources, prompts, completions,
  tasks and unknown methods are refused (they could read or change state
  outside the policy model).
* Server->client sampling requests are refused and the ``sampling``
  capability is removed from what the client advertises downstream.
* Responses from the server are only relayed for requests the proxy
  actually forwarded.
* Any failure (bad message, evaluation error, audit failure, revocation
  state unavailable, downstream crash) results in a denial or an error,
  never in a forwarded call.

Both MCP lifecycles are relayed: the handshake era (``initialize``,
protocol versions up to 2025-11-25) and the stateless era (``server/discover``
and per-request ``_meta``, 2026-07-28).
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import threading
from typing import IO, Any

from ..audit import suppress_audit_errors
from ..service import AuthorizationBackend
from .jsonrpc import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    FramingError,
    LineWriter,
    decode,
    error_response,
    id_key,
    is_valid_id,
    iter_lines,
    result_response,
)

PROTOCOL_VERSION_META = "io.modelcontextprotocol/protocolVersion"
CLIENT_CAPS_META = "io.modelcontextprotocol/clientCapabilities"
CLIENT_INFO_META = "io.modelcontextprotocol/clientInfo"

# Client -> server requests relayed (tools/call is relayed only when authorized).
CLIENT_REQUESTS = {
    "initialize",
    "ping",
    "server/discover",
    "tools/list",
    "tools/call",
    "logging/setLevel",
    "subscriptions/listen",
}
CLIENT_NOTIFICATIONS = {
    "notifications/initialized",
    "notifications/cancelled",
    "notifications/progress",
    "notifications/roots/list_changed",
}
# Server -> client traffic relayed.
SERVER_REQUESTS = {"ping", "roots/list", "elicitation/create"}
SERVER_NOTIFICATIONS = {
    "notifications/tools/list_changed",
    "notifications/progress",
    "notifications/message",
    "notifications/cancelled",
}
SERVER_CAPABILITIES_KEPT = {"tools", "logging"}


def _log(message: str) -> None:
    try:
        sys.stderr.write(f"[agenttrust] {message}\n")
        sys.stderr.flush()
    except (OSError, ValueError):
        pass


def _is_modern(msg: dict[str, Any]) -> bool:
    params = msg.get("params")
    meta = params.get("_meta") if isinstance(params, dict) else None
    return isinstance(meta, dict) and PROTOCOL_VERSION_META in meta


def _strip_client_sampling(msg: dict[str, Any]) -> None:
    """Do not let the downstream server learn it may drive the client's LLM."""
    params = msg.get("params")
    if not isinstance(params, dict):
        return
    caps = params.get("capabilities")
    if msg.get("method") == "initialize" and isinstance(caps, dict):
        caps.pop("sampling", None)
    meta = params.get("_meta")
    if isinstance(meta, dict) and isinstance(meta.get(CLIENT_CAPS_META), dict):
        meta[CLIENT_CAPS_META].pop("sampling", None)


def _filter_server_capabilities(result: Any) -> None:
    if isinstance(result, dict) and isinstance(result.get("capabilities"), dict):
        caps = result["capabilities"]
        for key in list(caps):
            if key not in SERVER_CAPABILITIES_KEPT:
                caps.pop(key)


class McpProxy:
    def __init__(
        self,
        backend: AuthorizationBackend,
        command: list[str],
        *,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        client_in: IO[bytes] | None = None,
        client_out: IO[bytes] | None = None,
        annotate_tools: bool = True,
    ):
        self.backend = backend
        self.command = command
        self.env = env
        self.cwd = cwd
        self.client_in = client_in or sys.stdin.buffer
        self.client = LineWriter(client_out or sys.stdout.buffer)
        self.annotate_tools = annotate_tools
        self.server: LineWriter | None = None
        self.proc: subprocess.Popen[bytes] | None = None
        self._lock = threading.Lock()
        self._pending_client: dict[str, str] = {}  # id -> method forwarded downstream
        self._pending_server: set[str] = set()  # ids of server->client requests relayed
        self._done = threading.Event()
        self._exit_code = 0
        self._client_claimed: dict[str, Any] | None = None

    # ------------------------------------------------------------------ run
    def run(self) -> int:
        try:
            self.proc = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=self.env,
                cwd=self.cwd,
                bufsize=0,
            )
        except OSError as exc:
            _log(f"cannot start downstream MCP server {self.command[0]!r}: {exc}")
            with suppress_audit_errors():
                self.backend.record_event({"event": "downstream_start_failed", "detail": str(exc)[:300]})
            return 1
        assert self.proc.stdin and self.proc.stdout and self.proc.stderr
        self.server = LineWriter(self.proc.stdin)
        with suppress_audit_errors():
            self.backend.record_event({"event": "proxy_start", "visible_tools": sorted(self.backend.visible_tools())})
        threads = [
            threading.Thread(target=self._client_loop, name="client-reader", daemon=True),
            threading.Thread(target=self._server_loop, name="server-reader", daemon=True),
            threading.Thread(target=self._stderr_loop, args=(self.proc.stderr,), name="server-stderr", daemon=True),
        ]
        for t in threads:
            t.start()
        self._done.wait()
        self._shutdown()
        threads[1].join(timeout=2)
        with suppress_audit_errors():
            self.backend.record_event({"event": "proxy_stop", "exit_code": self._exit_code})
        return self._exit_code

    def stop(self) -> None:
        """Request a clean shutdown (used by signal handlers)."""
        self._done.set()

    def _shutdown(self) -> None:
        if self.server:
            self.server.close()
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()

    def _stderr_loop(self, stream: IO[bytes]) -> None:
        for line in iter(stream.readline, b""):
            try:
                sys.stderr.buffer.write(b"[downstream] " + line)
                sys.stderr.flush()
            except (OSError, ValueError, AttributeError):
                pass

    # --------------------------------------------------------- client side
    def _client_loop(self) -> None:
        try:
            for item in iter_lines(self.client_in):
                if isinstance(item, FramingError):
                    self.client.send(error_response(None, PARSE_ERROR, str(item)))
                    continue
                try:
                    msg = decode(item)
                except FramingError as exc:
                    self.client.send(error_response(None, PARSE_ERROR, f"invalid JSON: {exc}"))
                    continue
                try:
                    self._handle_client(msg)
                except Exception as exc:  # noqa: BLE001 - never crash open; answer with an error
                    _log(f"internal error handling client message: {type(exc).__name__}: {exc}")
                    req_id = msg.get("id") if isinstance(msg, dict) and is_valid_id(msg.get("id")) else None
                    if req_id is not None:
                        self.client.send(error_response(req_id, INTERNAL_ERROR, "AgentTrust proxy internal error"))
        finally:
            # Client went away: stop the downstream server.
            self._done.set()

    def _handle_client(self, msg: Any) -> None:
        if isinstance(msg, list):
            self.client.send(error_response(None, INVALID_REQUEST, "JSON-RPC batches are not supported"))
            return
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            self.client.send(error_response(None, INVALID_REQUEST, "not a JSON-RPC 2.0 message"))
            return
        method = msg.get("method")
        has_id = "id" in msg
        if method is None:
            self._relay_client_response(msg)
            return
        if not isinstance(method, str):
            self.client.send(error_response(None, INVALID_REQUEST, "method must be a string"))
            return
        if has_id and not is_valid_id(msg["id"]):
            self.client.send(error_response(None, INVALID_REQUEST, "request id must be a string or integer"))
            return

        if not has_id:  # notification
            if method in CLIENT_NOTIFICATIONS:
                self._send_server(msg)
            return

        req_id = msg["id"]
        if method not in CLIENT_REQUESTS:
            with suppress_audit_errors():
                self.backend.record_event({"event": "method_blocked", "method": method[:128]})
            self.client.send(
                error_response(
                    req_id, METHOD_NOT_FOUND, f"Method {method!r} is not available through the AgentTrust proxy"
                )
            )
            return

        _strip_client_sampling(msg)
        if method == "initialize":
            params = msg.get("params")
            if isinstance(params, dict) and isinstance(params.get("clientInfo"), dict):
                self._client_claimed = params["clientInfo"]
        elif _is_modern(msg) and self._client_claimed is None:
            info = msg["params"]["_meta"].get(CLIENT_INFO_META)
            if isinstance(info, dict):
                self._client_claimed = info

        if method == "tools/call":
            if not self._authorize_call(msg):
                return

        key = id_key(req_id)
        with self._lock:
            if key in self._pending_client:
                self.client.send(error_response(req_id, INVALID_REQUEST, "duplicate in-flight request id"))
                return
            self._pending_client[key] = method
        if not self._send_server(msg):
            with self._lock:
                self._pending_client.pop(key, None)
            self.client.send(error_response(req_id, INTERNAL_ERROR, "downstream MCP server is unavailable"))

    def _authorize_call(self, msg: dict[str, Any]) -> bool:
        """Return True if the call may be forwarded; otherwise answer the client."""
        req_id = msg["id"]
        params = msg.get("params")
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            self.client.send(error_response(req_id, INVALID_PARAMS, "tools/call requires params.name"))
            return False
        tool = params["name"]
        arguments = params.get("arguments", {})
        decision = self.backend.authorize_tool_call(tool, arguments)
        if decision.allowed:
            _log(f"ALLOW {tool} ({decision.reason})")
            return True
        _log(f"DENY  {tool} ({decision.reason})")
        detail = decision.detail.rstrip(".")
        text = (
            f"AgentTrust denied this tool call ({decision.reason})"
            + (f": {detail}." if detail else ".")
            + " This decision is enforced outside the model and cannot be overridden from the conversation."
        )
        result: dict[str, Any] = {
            "content": [{"type": "text", "text": text}],
            "isError": True,
        }
        if _is_modern(msg):
            result["resultType"] = "complete"
        self.client.send(result_response(req_id, result))
        return False

    def _relay_client_response(self, msg: dict[str, Any]) -> None:
        if not ("result" in msg or "error" in msg) or not is_valid_id(msg.get("id")):
            return
        key = id_key(msg["id"])
        with self._lock:
            if key not in self._pending_server:
                return
            self._pending_server.discard(key)
        self._send_server(msg)

    def _send_server(self, msg: dict[str, Any]) -> bool:
        return bool(self.server and self.server.send(msg))

    # --------------------------------------------------------- server side
    def _server_loop(self) -> None:
        assert self.proc and self.proc.stdout
        try:
            for item in iter_lines(self.proc.stdout):
                if isinstance(item, FramingError):
                    _log("dropped oversized message from downstream server")
                    continue
                try:
                    msg = decode(item)
                except FramingError as exc:
                    _log(f"dropped invalid message from downstream server: {exc}")
                    continue
                try:
                    self._handle_server(msg)
                except Exception as exc:  # noqa: BLE001
                    _log(f"internal error handling server message: {type(exc).__name__}: {exc}")
        finally:
            self._on_downstream_exit()

    def _handle_server(self, msg: Any) -> None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return
        method = msg.get("method")
        if method is None:  # response to a client request
            if not is_valid_id(msg.get("id")):
                return
            key = id_key(msg["id"])
            with self._lock:
                forwarded = self._pending_client.pop(key, None)
            if forwarded is None:
                return  # unsolicited response: drop
            if "result" in msg:
                self._rewrite_result(forwarded, msg)
            self.client.send(msg)
            return
        if not isinstance(method, str):
            return
        if "id" in msg:  # server -> client request
            if not is_valid_id(msg["id"]):
                return
            if method not in SERVER_REQUESTS:
                with suppress_audit_errors():
                    self.backend.record_event({"event": "server_request_blocked", "method": method[:128]})
                self._send_server(
                    error_response(msg["id"], METHOD_NOT_FOUND, f"{method} is blocked by the AgentTrust proxy")
                )
                return
            with self._lock:
                self._pending_server.add(id_key(msg["id"]))
            self.client.send(msg)
            return
        if method in SERVER_NOTIFICATIONS:
            self.client.send(msg)

    def _rewrite_result(self, method: str, msg: dict[str, Any]) -> None:
        result = msg.get("result")
        if method in ("initialize", "server/discover"):
            _filter_server_capabilities(result)
        elif method == "tools/list" and isinstance(result, dict):
            tools = result.get("tools")
            if not isinstance(tools, list):
                result["tools"] = []
                return
            visible = self.backend.visible_tools()
            kept, hidden = [], []
            for tool in tools:
                name = tool.get("name") if isinstance(tool, dict) else None
                if isinstance(name, str) and name in visible:
                    kept.append(self._annotate(tool))
                else:
                    hidden.append(name if isinstance(name, str) else "?")
            result["tools"] = kept
            with suppress_audit_errors():
                self.backend.record_event(
                    {"event": "tools_list", "exposed": [t["name"] for t in kept], "hidden_count": len(hidden)}
                )

    def _annotate(self, tool: dict[str, Any]) -> dict[str, Any]:
        if not self.annotate_tools:
            return tool
        tool = copy.deepcopy(tool)
        summary = self.backend.describe_tool(tool["name"])
        if summary:
            note = f"[AgentTrust: allowed only with {summary}]"
            desc = tool.get("description")
            tool["description"] = f"{desc}\n\n{note}" if isinstance(desc, str) and desc else note
        return tool

    def _on_downstream_exit(self) -> None:
        with self._lock:
            pending = list(self._pending_client)
            self._pending_client.clear()
        if not self._done.is_set():
            _log("downstream MCP server exited; closing the proxy")
            with suppress_audit_errors():
                self.backend.record_event({"event": "downstream_exited", "pending_requests": len(pending)})
            for key in pending:
                self.client.send(
                    error_response(json.loads(key), INTERNAL_ERROR, "downstream MCP server exited before answering")
                )
            self._exit_code = 1
        self._done.set()
