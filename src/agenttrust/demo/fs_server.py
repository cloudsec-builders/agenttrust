"""Synthetic file-system MCP server used for the AgentTrust demo.

It is intentionally *unrestricted* inside its root: it will happily overwrite
or delete any file in the demo workspace. AgentTrust is what limits it.

It still confines itself to ``--root`` (no absolute paths, no ``..``, no
symlinks) as defense in depth: a downstream server should never rely on the
proxy alone. Never point it at a real project.

Run: ``python -m agenttrust.demo.fs_server --root /tmp/demo-workspace``
"""

from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import stat
import sys
from typing import Any

from ..errors import PolicyError
from ..mcp.jsonrpc import (
    INVALID_PARAMS,
    METHOD_NOT_FOUND,
    FramingError,
    decode,
    encode,
    error_response,
    iter_lines,
    result_response,
)
from ..paths import canonical_path

SUPPORTED_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
MAX_READ = 1024 * 1024

TOOLS: list[dict[str, Any]] = [
    {
        "name": "list_files",
        "description": "List files in a directory of the demo workspace.",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string", "default": "."}}},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "read_file",
        "description": "Read a UTF-8 text file from the demo workspace.",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "write_file",
        "description": "Create or overwrite a text file in the demo workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path", "content"],
        },
        "annotations": {"destructiveHint": True},
    },
    {
        "name": "delete_file",
        "description": "Delete a file from the demo workspace.",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
        "annotations": {"destructiveHint": True},
    },
    {
        "name": "delete_directory",
        "description": "Recursively delete a directory in the demo workspace (like rm -rf).",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
        "annotations": {"destructiveHint": True},
    },
]


class ToolFailure(Exception):
    pass


class Workspace:
    def __init__(self, root: pathlib.Path):
        self.root = root.resolve(strict=True)

    def resolve(self, raw: Any, *, must_exist: bool = True) -> pathlib.Path:
        try:
            rel = canonical_path(raw)
        except PolicyError as exc:
            raise ToolFailure(f"invalid path: {exc}") from exc
        target = self.root if rel == "." else self.root.joinpath(*rel.split("/"))
        # Refuse symlinks anywhere on the way down.
        current = self.root
        for part in [] if rel == "." else rel.split("/"):
            current = current / part
            try:
                if stat.S_ISLNK(os.lstat(current).st_mode):
                    raise ToolFailure("symlinks are not followed")
            except FileNotFoundError:
                if must_exist:
                    raise ToolFailure(f"{rel} does not exist") from None
                break
        return target

    def list_files(self, path: Any = ".") -> str:
        target = self.resolve(path)
        if not target.is_dir():
            raise ToolFailure("not a directory")
        entries = sorted(p.name + ("/" if p.is_dir() else "") for p in target.iterdir())
        return "\n".join(entries) or "(empty)"

    def read_file(self, path: Any) -> str:
        target = self.resolve(path)
        if not target.is_file():
            raise ToolFailure("not a file")
        data = target.read_bytes()[:MAX_READ]
        return data.decode("utf-8", "replace")

    def write_file(self, path: Any, content: Any) -> str:
        if not isinstance(content, str):
            raise ToolFailure("content must be a string")
        target = self.resolve(path, must_exist=False)
        if target == self.root:
            raise ToolFailure("cannot write the workspace root")
        target.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(target, flags, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        return f"wrote {len(content)} characters to {target.relative_to(self.root).as_posix()}"

    def delete_file(self, path: Any) -> str:
        target = self.resolve(path)
        if not target.is_file():
            raise ToolFailure("not a file")
        target.unlink()
        return f"deleted {target.relative_to(self.root).as_posix()}"

    def delete_directory(self, path: Any) -> str:
        target = self.resolve(path)
        if target == self.root or not target.is_dir():
            raise ToolFailure("not a deletable directory")
        shutil.rmtree(target)
        return f"deleted directory {target.relative_to(self.root).as_posix()}"


def handle(ws: Workspace, msg: Any) -> dict[str, Any] | None:
    if not isinstance(msg, dict) or "method" not in msg:
        return None
    method, req_id, params = msg["method"], msg.get("id"), msg.get("params") or {}
    if req_id is None:
        return None  # notifications need no answer
    if method == "initialize":
        requested = params.get("protocolVersion")
        version = requested if requested in SUPPORTED_VERSIONS else SUPPORTED_VERSIONS[0]
        return result_response(
            req_id,
            {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}, "resources": {}},
                "serverInfo": {"name": "agenttrust-demo-fs", "version": "1.0.0"},
                "instructions": "Synthetic demo workspace. Contains no real data.",
            },
        )
    if method == "ping":
        return result_response(req_id, {})
    if method == "tools/list":
        return result_response(req_id, {"tools": TOOLS})
    if method == "tools/call":
        name, args = params.get("name"), params.get("arguments") or {}
        func = getattr(ws, name, None) if name in {t["name"] for t in TOOLS} else None
        if func is None:
            return error_response(req_id, INVALID_PARAMS, f"Unknown tool: {name}")
        try:
            text = func(**args)
            return result_response(req_id, {"content": [{"type": "text", "text": text}], "isError": False})
        except TypeError as exc:
            return result_response(
                req_id, {"content": [{"type": "text", "text": f"bad arguments: {exc}"}], "isError": True}
            )
        except (ToolFailure, OSError) as exc:
            return result_response(req_id, {"content": [{"type": "text", "text": str(exc)}], "isError": True})
    # Includes server/discover: this is a handshake-era server, so modern
    # clients fall back to initialize.
    return error_response(req_id, METHOD_NOT_FOUND, f"Method not found: {method}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AgentTrust synthetic demo MCP server")
    parser.add_argument("--root", required=True, type=pathlib.Path)
    args = parser.parse_args(argv)
    ws = Workspace(args.root)
    out = sys.stdout.buffer
    for item in iter_lines(sys.stdin.buffer):
        if isinstance(item, FramingError):
            continue
        try:
            msg = decode(item)
        except FramingError:
            out.write(encode(error_response(None, -32700, "parse error")))
            out.flush()
            continue
        reply = handle(ws, msg)
        if reply is not None:
            out.write(encode(reply))
            out.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
