"""AgentTrust MCP enforcement proxy (stdio).

The agent runtime (Claude Code, Codex, ...) launches ``agenttrust serve`` as
its MCP server. The proxy launches the real downstream MCP server as a child
process and relays a *validated subset* of MCP between them.

Supported surface (0.2.1); everything else is refused:

* Protocol versions: handshake era 2024-11-05, 2025-03-26, 2025-06-18,
  2025-11-25 (``initialize``); stateless era 2026-07-28 (``server/discover``
  and per-request ``_meta``).
* Client -> server requests: ``initialize``, ``ping``, ``server/discover``,
  ``tools/list``, ``tools/call``, ``logging/setLevel``. Notifications:
  ``initialized``, ``cancelled``, ``progress``.
* Server -> client: ``ping`` requests; notifications ``tools/list_changed``,
  ``progress``, ``message``, ``cancelled``.

Every relayed request is rebuilt from an allowlist of fields. For
``tools/call`` the only accepted parameters are ``name``, ``arguments`` and
``_meta`` (itself reduced to an allowlist of keys). Multi-round-trip
continuation fields (``inputResponses``, ``requestState``) and task
augmentation (``task``) are rejected before anything reaches the downstream
server, and results whose ``resultType`` is not ``complete``
(``input_required``, ``task``, ...) are not relayed. The client's capabilities
are replaced by ``{}`` so a compliant server never asks for sampling,
elicitation or roots, and server-initiated requests other than ``ping`` are
refused.

Each ``tools/call`` goes through: validate -> authorize (logged) -> confirm
immediately before forwarding (revocation and expiry re-checked, logged) ->
forward the exact validated object -> record the outcome reported by the
downstream server. Any failure denies or errors; nothing fails open.
"""

from __future__ import annotations

import copy
import dataclasses
import json
import subprocess
import sys
import threading
import uuid
from typing import IO, Any

from ..audit import suppress_audit_errors
from ..service import AuthorizationBackend, agent_message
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

HANDSHAKE_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
MODERN_VERSIONS = ("2026-07-28",)
UNSUPPORTED_PROTOCOL_VERSION = -32022

PROTOCOL_VERSION_META = "io.modelcontextprotocol/protocolVersion"
CLIENT_CAPS_META = "io.modelcontextprotocol/clientCapabilities"
CLIENT_INFO_META = "io.modelcontextprotocol/clientInfo"
LOG_LEVEL_META = "io.modelcontextprotocol/logLevel"
META_KEYS = {PROTOCOL_VERSION_META, CLIENT_CAPS_META, CLIENT_INFO_META, LOG_LEVEL_META, "progressToken"}

# Allowed params fields per relayed client request (``_meta`` handled separately).
CLIENT_REQUEST_FIELDS: dict[str, set[str]] = {
    "initialize": {"protocolVersion", "capabilities", "clientInfo"},
    "ping": set(),
    "server/discover": set(),
    "tools/list": {"cursor"},
    "tools/call": {"name", "arguments"},
    "logging/setLevel": {"level"},
}
CLIENT_NOTIFICATION_FIELDS: dict[str, set[str]] = {
    "notifications/initialized": set(),
    "notifications/cancelled": {"requestId", "reason"},
    "notifications/progress": {"progressToken", "progress", "total", "message"},
}
# tools/call fields of features that 0.2.1 deliberately does not support.
UNSUPPORTED_CALL_FIELDS = {
    "inputResponses": "multi-round-trip continuation (inputResponses)",
    "requestState": "multi-round-trip continuation (requestState)",
    "task": "task-augmented execution (task)",
}
SERVER_REQUESTS = {"ping"}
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


class RequestRejected(Exception):
    def __init__(self, code: int, message: str, data: Any = None):
        super().__init__(message)
        self.code, self.message, self.data = code, message, data


@dataclasses.dataclass
class Pending:
    method: str
    call_id: str | None = None
    tool: str | None = None


def _sanitize_meta(meta: Any) -> dict[str, Any] | None:
    if meta is None:
        return None
    if not isinstance(meta, dict):
        raise RequestRejected(INVALID_PARAMS, "_meta must be an object")
    clean = {k: v for k, v in meta.items() if k in META_KEYS}
    if CLIENT_CAPS_META in clean:
        # The downstream server sees a client without sampling, elicitation,
        # roots or extensions (tasks): no server-initiated interaction channel.
        clean[CLIENT_CAPS_META] = {}
    return clean


def _filter_server_capabilities(result: dict[str, Any]) -> None:
    caps = result.get("capabilities")
    if isinstance(caps, dict):
        result["capabilities"] = {k: v for k, v in caps.items() if k in SERVER_CAPABILITIES_KEPT}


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
        self._pending_client: dict[str, Pending] = {}
        self._pending_server: set[str] = set()
        self._done = threading.Event()
        self._exit_code = 0
        self._handshake_version: str | None = None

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
        self._fail_pending("proxy stopped before the downstream server answered")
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

    def _fail_pending(self, message: str) -> None:
        """Answer and record every request still waiting for the downstream server."""
        with self._lock:
            pending = list(self._pending_client.items())
            self._pending_client.clear()
        for key, p in pending:
            if p.call_id and p.tool is not None:
                # It may or may not have executed downstream.
                self.backend.record_outcome(p.call_id, p.tool, "unknown")
            self.client.send(error_response(json.loads(key), INTERNAL_ERROR, message))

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

    def _reject(self, req_id: Any, method: str, exc: RequestRejected) -> None:
        with suppress_audit_errors():
            self.backend.record_event(
                {"event": "request_rejected", "method": method[:128], "detail": exc.message[:300]}
            )
        _log(f"REJECT {method}: {exc.message}")
        self.client.send(error_response(req_id, exc.code, exc.message, exc.data))

    def _handle_client(self, msg: Any) -> None:
        if isinstance(msg, list):
            self.client.send(error_response(None, INVALID_REQUEST, "JSON-RPC batches are not supported"))
            return
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            self.client.send(error_response(None, INVALID_REQUEST, "not a JSON-RPC 2.0 message"))
            return
        method = msg.get("method")
        if method is None:
            self._relay_client_response(msg)
            return
        if not isinstance(method, str):
            self.client.send(error_response(None, INVALID_REQUEST, "method must be a string"))
            return
        if "id" not in msg:  # notification
            self._relay_client_notification(method, msg)
            return
        req_id = msg["id"]
        if not is_valid_id(req_id):
            self.client.send(error_response(None, INVALID_REQUEST, "request id must be a string or integer"))
            return
        if method not in CLIENT_REQUEST_FIELDS:
            with suppress_audit_errors():
                self.backend.record_event({"event": "method_blocked", "method": method[:128]})
            self.client.send(
                error_response(
                    req_id, METHOD_NOT_FOUND, f"Method {method!r} is not available through the AgentTrust proxy"
                )
            )
            return
        key = id_key(req_id)
        with self._lock:
            duplicate = key in self._pending_client
        if duplicate:
            self.client.send(error_response(req_id, INVALID_REQUEST, "duplicate in-flight request id"))
            return
        try:
            clean = self._sanitize_request(method, req_id, msg.get("params"))
        except RequestRejected as exc:
            self._reject(req_id, method, exc)
            return

        pending = Pending(method)
        if method == "tools/call":
            pending.call_id = uuid.uuid4().hex
            pending.tool = clean["params"]["name"]
            if not self._authorize(clean, pending):
                return
        with self._lock:
            raced = key in self._pending_client
            if not raced:
                self._pending_client[key] = pending
        if raced:
            if pending.call_id and pending.tool is not None:
                self.backend.record_outcome(pending.call_id, pending.tool, "unknown")
            self.client.send(error_response(req_id, INVALID_REQUEST, "duplicate in-flight request id"))
            return
        if not self._send_server(clean):
            with self._lock:
                self._pending_client.pop(key, None)
            if pending.call_id and pending.tool is not None:
                self.backend.record_outcome(pending.call_id, pending.tool, "unknown")
            self.client.send(error_response(req_id, INTERNAL_ERROR, "downstream MCP server is unavailable"))

    def _sanitize_request(self, method: str, req_id: Any, params: Any) -> dict[str, Any]:
        """Rebuild the request from allowlisted fields and check the protocol version."""
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise RequestRejected(INVALID_PARAMS, "params must be an object")
        allowed = CLIENT_REQUEST_FIELDS[method]
        unknown = set(params) - allowed - {"_meta"}
        if method == "tools/call" and unknown:
            unsupported = [UNSUPPORTED_CALL_FIELDS[f] for f in sorted(unknown) if f in UNSUPPORTED_CALL_FIELDS]
            other = sorted(f for f in unknown if f not in UNSUPPORTED_CALL_FIELDS)
            parts = unsupported + ([f"unexpected fields {other}"] if other else [])
            raise RequestRejected(
                INVALID_PARAMS, "AgentTrust 0.2.1 does not support " + "; ".join(parts) + " in tools/call"
            )
        clean: dict[str, Any] = {k: v for k, v in params.items() if k in allowed}
        meta = _sanitize_meta(params.get("_meta"))
        if meta is not None:
            clean["_meta"] = meta

        version = meta.get(PROTOCOL_VERSION_META) if meta else None
        if version is not None:
            if version not in MODERN_VERSIONS:
                raise RequestRejected(
                    UNSUPPORTED_PROTOCOL_VERSION,
                    "Unsupported protocol version",
                    {"supported": list(MODERN_VERSIONS), "requested": version},
                )
        elif method == "server/discover":
            raise RequestRejected(INVALID_PARAMS, "server/discover requires a protocol version in _meta")
        elif method not in ("initialize", "ping") and self._handshake_version is None:
            raise RequestRejected(INVALID_REQUEST, "no supported protocol version negotiated: initialize first")

        if method == "initialize":
            if not isinstance(clean.get("protocolVersion"), str):
                raise RequestRejected(INVALID_PARAMS, "initialize requires protocolVersion")
            clean["capabilities"] = {}
        if method == "tools/call":
            if not isinstance(clean.get("name"), str) or not clean["name"]:
                raise RequestRejected(INVALID_PARAMS, "tools/call requires params.name")
            if "arguments" in clean and not isinstance(clean["arguments"], dict):
                raise RequestRejected(INVALID_PARAMS, "tools/call arguments must be an object")
        return {"jsonrpc": "2.0", "id": req_id, "method": method, "params": clean}

    def _deny(self, msg: dict[str, Any], decision: Any) -> None:
        description = getattr(self.backend, "rule_description", lambda d: None)(decision)
        result: dict[str, Any] = {
            "content": [{"type": "text", "text": agent_message(decision, description)}],
            "isError": True,
        }
        if PROTOCOL_VERSION_META in (msg["params"].get("_meta") or {}):
            result["resultType"] = "complete"
        self.client.send(result_response(msg["id"], result))

    def _authorize(self, msg: dict[str, Any], pending: Pending) -> bool:
        """Authorize, then confirm immediately before forwarding. Answers the client on denial."""
        assert pending.call_id is not None and pending.tool is not None
        arguments = msg["params"].get("arguments", {})
        decision = self.backend.authorize_tool_call(pending.tool, arguments, call_id=pending.call_id)
        if not decision.allowed:
            _log(f"DENY  {pending.tool} ({decision.reason})")
            self._deny(msg, decision)
            return False
        confirm = self.backend.confirm_forward(pending.call_id, pending.tool)
        if not confirm.allowed:
            _log(f"ABORT {pending.tool} ({confirm.reason})")
            self._deny(msg, confirm)
            return False
        if decision.reason == "observed":
            _log(f"OBSERVE {pending.tool}: {decision.detail}; forwarded only because observation mode is on")
        else:
            _log(f"ALLOW {pending.tool} ({decision.reason})")
        return True

    def _relay_client_notification(self, method: str, msg: dict[str, Any]) -> None:
        if method not in CLIENT_NOTIFICATION_FIELDS:
            return
        params = msg.get("params")
        if params is not None and not isinstance(params, dict):
            return
        allowed = CLIENT_NOTIFICATION_FIELDS[method]
        clean: dict[str, Any] = {k: v for k, v in (params or {}).items() if k in allowed}
        try:
            meta = _sanitize_meta((params or {}).get("_meta"))
        except RequestRejected:
            return
        if meta is not None:
            clean["_meta"] = meta
        if method == "notifications/cancelled" and is_valid_id(clean.get("requestId")):
            with self._lock:
                p = self._pending_client.get(id_key(clean["requestId"]))
            if p and p.call_id and p.tool is not None:
                self.backend.record_outcome(p.call_id, p.tool, "cancel_requested")
        out: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            out["params"] = clean
        self._send_server(out)

    def _relay_client_response(self, msg: dict[str, Any]) -> None:
        if not ("result" in msg or "error" in msg) or not is_valid_id(msg.get("id")):
            return
        key = id_key(msg["id"])
        with self._lock:
            if key not in self._pending_server:
                return
            self._pending_server.discard(key)
        out: dict[str, Any] = {"jsonrpc": "2.0", "id": msg["id"]}
        if "error" in msg:
            out["error"] = msg["error"]
        else:
            out["result"] = msg["result"]
        self._send_server(out)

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
                pending = self._pending_client.pop(key, None)
            if pending is None:
                return  # unsolicited response: drop
            self._relay_response(pending, msg)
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
            self.client.send({"jsonrpc": "2.0", "id": msg["id"], "method": method})
            return
        if method in SERVER_NOTIFICATIONS:
            if method == "notifications/tools/list_changed":
                self.backend.definitions_changed()  # pinned tools must be listed again
            self.client.send(msg)

    def _relay_response(self, pending: Pending, msg: dict[str, Any]) -> None:
        req_id = msg["id"]
        call = (pending.call_id, pending.tool) if pending.method == "tools/call" else None
        if "error" in msg:
            if call and call[0] and call[1] is not None:
                code = msg["error"].get("code") if isinstance(msg["error"], dict) else None
                self.backend.record_outcome(call[0], call[1], "protocol_error", error_code=code)
            self.client.send({"jsonrpc": "2.0", "id": req_id, "error": msg["error"]})
            return
        result = msg.get("result")
        if not isinstance(result, dict):
            if call and call[0] and call[1] is not None:
                self.backend.record_outcome(call[0], call[1], "invalid_result")
            self.client.send(error_response(req_id, INTERNAL_ERROR, "downstream returned a malformed result"))
            return
        result_type = result.get("resultType", "complete")
        if result_type != "complete":
            self._reject_result_type(pending, req_id, result_type)
            return
        if call and call[0] and call[1] is not None:
            outcome = "tool_error" if result.get("isError") is True else "completed"
            size = len(json.dumps(result, ensure_ascii=False))
            self.backend.record_outcome(call[0], call[1], outcome, result_bytes=size)
        else:
            problem = self._rewrite_result(pending.method, result)
            if problem:
                _log(problem)
                with suppress_audit_errors():
                    self.backend.record_event(
                        {"event": "result_rejected", "method": pending.method, "detail": problem[:300]}
                    )
                self.client.send(error_response(req_id, INVALID_PARAMS, problem))
                return
        self.client.send({"jsonrpc": "2.0", "id": req_id, "result": result})

    def _reject_result_type(self, pending: Pending, req_id: Any, result_type: Any) -> None:
        label = str(result_type)[:64]
        _log(f"REJECT result of {pending.method}: resultType {label!r} is not supported")
        if pending.method == "tools/call" and pending.call_id and pending.tool is not None:
            outcome = "input_required_rejected" if result_type == "input_required" else "task_rejected"
            self.backend.record_outcome(pending.call_id, pending.tool, outcome, result_type=label)
            if result_type == "input_required":
                note = (
                    "the downstream server asked for additional input (input_required). Interactive tool calls "
                    "are not supported by AgentTrust 0.2.1, so the request was not continued"
                )
            else:
                note = (
                    f"the downstream server returned an unsupported result type ({label}). The operation may "
                    "still be running on the downstream server"
                )
            self.client.send(
                result_response(
                    req_id,
                    {
                        "content": [{"type": "text", "text": f"AgentTrust: {note}."}],
                        "isError": True,
                        "resultType": "complete",
                    },
                )
            )
            return
        with suppress_audit_errors():
            self.backend.record_event({"event": "result_rejected", "method": pending.method, "result_type": label})
        self.client.send(error_response(req_id, INTERNAL_ERROR, f"unsupported resultType {label!r}"))

    def _rewrite_result(self, method: str, result: dict[str, Any]) -> str | None:
        """Filter a non-call result in place. Returns an error message to refuse it."""
        if method == "initialize":
            version = result.get("protocolVersion")
            if version not in HANDSHAKE_VERSIONS:
                return f"downstream negotiated an unsupported protocol version: {str(version)[:32]!r}"
            _filter_server_capabilities(result)
            self._handshake_version = version
        elif method == "server/discover":
            _filter_server_capabilities(result)
            versions = result.get("supportedVersions")
            result["supportedVersions"] = (
                [v for v in versions if v in MODERN_VERSIONS] if isinstance(versions, list) else []
            )
        elif method == "tools/list":
            tools = result.get("tools")
            if not isinstance(tools, list):
                result["tools"] = []
                return None
            kept, hidden = [], []
            for tool in tools:
                name = tool.get("name") if isinstance(tool, dict) else None
                execution = tool.get("execution") if isinstance(tool, dict) else None
                needs_task = isinstance(execution, dict) and execution.get("taskSupport") == "required"
                if (
                    isinstance(name, str)
                    and self.backend.tool_visible(name)
                    and not needs_task
                    and self.backend.definition_ok(tool)
                ):
                    kept.append(self._annotate(tool))
                else:
                    hidden.append(name if isinstance(name, str) else "?")
            result["tools"] = kept
            with suppress_audit_errors():
                self.backend.record_event(
                    {"event": "tools_list", "exposed": [t["name"] for t in kept], "hidden_count": len(hidden)}
                )
        return None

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
        if not self._done.is_set():
            _log("downstream MCP server exited; closing the proxy")
            with self._lock:
                count = len(self._pending_client)
            with suppress_audit_errors():
                self.backend.record_event({"event": "downstream_exited", "pending_requests": count})
            self._fail_pending("downstream MCP server exited before answering")
            self._exit_code = 1
        self._done.set()
