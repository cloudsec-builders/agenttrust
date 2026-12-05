"""Local broker (0.3.0 milestone B1): the proxy behind an authenticated Unix socket.

``agenttrust broker`` runs as a dedicated OS user that owns the AgentTrust
home. ``agenttrust connect`` is the stdio shim an agent runtime launches; it
holds no keys, credentials or state.

Identity comes from the kernel, not from the client: the broker reads the
connecting process's uid with ``SO_PEERCRED`` (Linux) or ``LOCAL_PEERCRED``
(macOS) and maps it to agent identities in ``<home>/broker.toml``::

    [[clients]]
    uid = 1002
    agent = "claude-code"
    servers = ["demo-fs"]

The client may only *select* among the identities mapped to its uid. Two
processes of the same uid cannot be told apart, so one OS user per agent is
needed for per-agent identity (docs/BROKER_ARCHITECTURE.md, AT-06).

Wire protocol: the client sends one JSON line ``{"server": ..., "agent": ...}``
("agent" optional), the broker answers one JSON line ``{"ok": true, ...}`` or
``{"error": ...}``, then the connection carries newline-delimited MCP exactly
as stdio does.
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
import os
import pathlib
import socket
import stat
import struct
import sys
import threading
import tomllib
from typing import IO, Any

from .audit import DecisionLog
from .canonical import strict_loads
from .config import Home
from .errors import AgentTrustError, ConfigError
from .mcp.proxy import McpProxy
from .service import Authorizer, TrustedContext, find_current_mandate

MAX_HELLO = 4096
HELLO_TIMEOUT = 10.0


class BrokerError(AgentTrustError):
    pass


def peer_credentials(conn: socket.socket) -> tuple[int, int | None]:
    """(uid, pid) of the process at the other end of a Unix socket, from the kernel."""
    if hasattr(socket, "SO_PEERCRED"):  # Linux
        pid, uid, _gid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        return uid, pid
    if sys.platform == "darwin":
        # SOL_LOCAL=0, LOCAL_PEERCRED=1 -> struct xucred {u_int version; uid_t uid; ...}; LOCAL_PEERPID=2
        version, uid = struct.unpack_from("II", conn.getsockopt(0, 1, 256))
        if version != 0:
            raise BrokerError(f"unexpected xucred version {version}")
        return uid, struct.unpack("i", conn.getsockopt(0, 2, 4))[0]
    raise BrokerError("peer credentials are not supported on this platform")


@dataclasses.dataclass(frozen=True)
class ClientGrant:
    uid: int
    agent: str
    servers: frozenset[str]


def load_grants(home: Home) -> list[ClientGrant]:
    path = home.root / "broker.toml"
    try:
        with open(path, "rb") as fh:
            doc = tomllib.load(fh)
    except FileNotFoundError as exc:
        raise ConfigError(f"{path} not found: map client uids to agents first") from exc
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"cannot parse {path}: {exc}") from exc
    grants = []
    for i, c in enumerate(doc.get("clients", [])):
        uid, agent, servers = c.get("uid"), c.get("agent"), c.get("servers")
        if not (
            isinstance(uid, int)
            and not isinstance(uid, bool)
            and uid >= 0
            and isinstance(agent, str)
            and agent
            and isinstance(servers, list)
            and all(isinstance(s, str) for s in servers)
        ):
            raise ConfigError(f"broker.toml clients[{i}] needs uid (int), agent (string), servers (list)")
        grants.append(ClientGrant(uid, agent, frozenset(servers)))
    return grants


def select_identity(grants: list[ClientGrant], uid: int, server: Any, agent: Any) -> str:
    """Pick the agent identity for this uid. The client can narrow, never widen."""
    if not isinstance(server, str) or (agent is not None and not isinstance(agent, str)):
        raise BrokerError('hello must be {"server": str, "agent": str (optional)}')
    mine = [g for g in grants if g.uid == uid]
    if not mine:
        raise BrokerError(f"uid {uid} is not mapped to any agent")
    if agent is not None:
        mine = [g for g in mine if g.agent == agent]
        if not mine:
            raise BrokerError(f"agent {agent!r} is not mapped to uid {uid}")
    mine = [g for g in mine if server in g.servers]
    agents = sorted({g.agent for g in mine})
    if not agents:
        raise BrokerError(f"server {server!r} is not allowed for uid {uid}")
    if len(agents) > 1:
        raise BrokerError(f"uid {uid} maps to several agents {agents}; pass --agent")
    return agents[0]


def _send_line(out: IO[bytes], obj: dict[str, Any]) -> None:
    out.write((json.dumps(obj) + "\n").encode())
    out.flush()


def handle_connection(home: Home, conn: socket.socket) -> None:
    rfile, wfile = conn.makefile("rb"), conn.makefile("wb")
    log = DecisionLog(home.audit_path)
    uid: int | None = None
    try:
        uid, pid = peer_credentials(conn)
        conn.settimeout(HELLO_TIMEOUT)
        line = rfile.readline(MAX_HELLO + 1)
        conn.settimeout(None)
        if not line or len(line) > MAX_HELLO:
            raise BrokerError("missing or oversized hello")
        hello = strict_loads(line)
        if not isinstance(hello, dict) or set(hello) - {"server", "agent"}:
            raise BrokerError('hello must be {"server": str, "agent": str (optional)}')
        agent = select_identity(load_grants(home), uid, hello.get("server"), hello.get("agent"))
        server = hello["server"]
        profile = home.server(server)
        authorizer = Authorizer.from_home(
            home, find_current_mandate(home, agent, server), TrustedContext(agent, server)
        )
    except (AgentTrustError, OSError, ValueError) as exc:
        with contextlib.suppress(AgentTrustError):
            log.append({"event": "broker_refused", "peer_uid": uid, "detail": str(exc)[:300]})
        with contextlib.suppress(OSError):
            _send_line(wfile, {"error": str(exc)[:300]})
        conn.close()
        return
    with contextlib.suppress(AgentTrustError):
        authorizer.record_event({"event": "broker_client", "peer_uid": uid, "peer_pid": pid})
    _send_line(wfile, {"ok": True, "agent": agent, "server": server, "mandate_id": authorizer.mandate.mandate_id})
    proxy = McpProxy(
        authorizer,
        [profile.command, *profile.args],
        env=profile.process_env(),
        cwd=profile.cwd,
        client_in=rfile,
        client_out=wfile,
    )
    try:
        proxy.run()
    finally:
        conn.close()  # also unblocks the proxy's client reader if the downstream side ended first


def serve_socket(home: Home, path: pathlib.Path) -> None:
    """Accept connections forever, one proxy thread per connection."""
    load_grants(home)  # refuse to start without a valid mapping
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        if not stat.S_ISSOCK(os.lstat(path).st_mode):
            raise BrokerError(f"{path} exists and is not a socket")
        path.unlink()
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    # Anyone may connect; authorization is the kernel-reported uid, checked per connection.
    os.chmod(path, 0o666)  # noqa: S103 - access control is the per-connection peer uid check
    listener.listen(16)
    print(f"[agenttrust] broker listening on {path}", file=sys.stderr, flush=True)
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=handle_connection, args=(home, conn), daemon=True).start()


def connect(path: str, server: str, agent: str | None) -> int:
    """stdio <-> broker socket. Holds no keys, credentials or state."""
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        conn.connect(path)
    except OSError as exc:
        print(f"error: cannot reach the AgentTrust broker at {path}: {exc}", file=sys.stderr)
        return 1
    hello: dict[str, Any] = {"server": server}
    if agent:
        hello["agent"] = agent
    conn.sendall((json.dumps(hello) + "\n").encode())
    rfile = conn.makefile("rb")
    try:
        reply = json.loads(rfile.readline(MAX_HELLO) or b"{}")
    except ValueError:
        reply = {}
    if not reply.get("ok"):
        print(f"error: broker refused the connection: {reply.get('error', 'no answer')}", file=sys.stderr)
        return 1
    print(
        f"[agenttrust] connected as {reply['agent']!r} to {reply['server']!r} (mandate {reply['mandate_id']})",
        file=sys.stderr,
    )

    def pump_stdin() -> None:
        fd = sys.stdin.fileno()
        while chunk := os.read(fd, 65536):
            conn.sendall(chunk)
        with contextlib.suppress(OSError):
            conn.shutdown(socket.SHUT_WR)

    threading.Thread(target=pump_stdin, daemon=True).start()
    out = sys.stdout.buffer
    while chunk := rfile.read1(65536):
        out.write(chunk)
        out.flush()
    return 0
