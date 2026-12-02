"""Newline-delimited JSON-RPC 2.0 framing for the MCP stdio transport.

Per the MCP stdio transport, each message is one line of UTF-8 JSON with no
embedded newlines. Logs go to stderr, never stdout.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from typing import IO, Any

from ..canonical import strict_loads
from ..errors import PolicyError

MAX_MESSAGE_BYTES = 16 * 1024 * 1024

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


class FramingError(Exception):
    """A line could not be decoded as a single JSON-RPC message."""


def iter_lines(stream: IO[bytes], limit: int = MAX_MESSAGE_BYTES) -> Iterator[bytes | FramingError]:
    """Yield raw lines; oversize lines are drained and reported as FramingError."""
    while True:
        line = stream.readline(limit + 1)
        if not line:
            return
        if len(line) > limit and not line.endswith(b"\n"):
            # Drain the rest of the oversized line.
            while True:
                rest = stream.readline(limit + 1)
                if not rest or rest.endswith(b"\n"):
                    break
            yield FramingError("message exceeds size limit")
            continue
        if line.strip():
            yield line


def decode(line: bytes) -> Any:
    try:
        return strict_loads(line.decode("utf-8"))
    except (UnicodeDecodeError, PolicyError) as exc:
        raise FramingError(str(exc)) from exc


def encode(message: dict[str, Any]) -> bytes:
    # json.dumps escapes control characters, so the output has no raw newline.
    return json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"


def is_valid_id(value: Any) -> bool:
    return (isinstance(value, str) and len(value) <= 256) or (isinstance(value, int) and not isinstance(value, bool))


def id_key(value: Any) -> str:
    return json.dumps(value)


def error_response(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def result_response(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


class LineWriter:
    """Thread-safe writer of framed messages."""

    def __init__(self, stream: IO[bytes]):
        self._stream = stream
        self._lock = threading.Lock()
        self.closed = False

    def send(self, message: dict[str, Any]) -> bool:
        data = encode(message)
        with self._lock:
            if self.closed:
                return False
            try:
                self._stream.write(data)
                self._stream.flush()
                return True
            except (OSError, ValueError):
                self.closed = True
                return False

    def close(self) -> None:
        with self._lock:
            if not self.closed:
                self.closed = True
                try:
                    self._stream.close()
                except (OSError, ValueError):
                    pass
