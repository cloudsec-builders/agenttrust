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
from .credentials import SESSION_ENV, session_for, validate_session
from .errors import AgentTrustError, ConfigError
from .fsutil import write_private_file
from .mcp.proxy import McpProxy
from .revocation import RevocationStore
from .service import Authorizer, TrustedContext, find_current_mandate, load_verified_mandate

MAX_HELLO = 1024 * 1024  # a submitted mandate travels in the hello line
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


def _broker_doc(home: Home) -> dict[str, Any]:
    path = home.root / "broker.toml"
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except FileNotFoundError as exc:
        raise ConfigError(f"{path} not found: map client uids to agents first") from exc
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"cannot parse {path}: {exc}") from exc


def load_revokers(home: Home) -> set[int]:
    """Uids allowed to revoke over the socket: every mapped client plus `revokers = [...]`."""
    extra = _broker_doc(home).get("revokers", [])
    if not isinstance(extra, list) or not all(isinstance(u, int) and not isinstance(u, bool) for u in extra):
        raise ConfigError("broker.toml revokers must be a list of uids")
    return set(extra) | {g.uid for g in load_grants(home)}


def load_grants(home: Home) -> list[ClientGrant]:
    doc = _broker_doc(home)
    clients = doc.get("clients", [])
    if not isinstance(clients, list) or not all(isinstance(c, dict) for c in clients):
        raise ConfigError("broker.toml clients must be [[clients]] tables")
    grants = []
    for i, c in enumerate(clients):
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


def admin_op(home: Home, uid: int, hello: dict[str, Any]) -> dict[str, Any]:
    """One-shot operations. There is deliberately no operation that removes a revocation."""
    op = hello["op"]
    if op == "info":
        if set(hello) != {"op"}:
            raise BrokerError("info takes no arguments")
        return {"ok": True, "instance_id": home.instance_id()}
    if op == "submit":
        if set(hello) != {"op", "mandate"} or not isinstance(hello["mandate"], dict):
            raise BrokerError('submit needs {"op": "submit", "mandate": {...}}')
        return {"ok": True, **submit_mandate(home, hello["mandate"])}
    if op == "tools":
        if set(hello) != {"op", "server"} or not isinstance(hello["server"], str):
            raise BrokerError('tools needs {"op": "tools", "server": str}')
        if uid not in load_revokers(home):  # it starts the downstream server
            raise BrokerError(f"uid {uid} may not list server tools")
        from .ops import fetch_tools

        return {"ok": True, "tools": fetch_tools(home, hello["server"])}
    if op == "revoke":
        if uid not in load_revokers(home):
            raise BrokerError(f"uid {uid} may not revoke")
        if set(hello) == {"op", "all"} and hello["all"] is True:
            return {
                "ok": True,
                "revoked_issued_before": RevocationStore(home.revocations_path).revoke_all_issued_before(),
            }
        mandate_id = hello.get("mandate_id")
        if set(hello) != {"op", "mandate_id"} or not isinstance(mandate_id, str):
            raise BrokerError('revoke needs {"op": "revoke", "mandate_id": str} or {"op": "revoke", "all": true}')
        home.mandate_path(mandate_id)  # validates the id
        RevocationStore(home.revocations_path).revoke(
            mandate_id, reason="revoked over the broker socket", by=f"uid:{uid}"
        )
        return {"ok": True, "mandate_id": mandate_id}
    raise BrokerError(f"unknown operation {str(op)[:32]!r}")


def submit_mandate(home: Home, mandate: dict[str, Any]) -> dict[str, Any]:
    """Store a mandate only if a scoped, trusted issuer signed it for this broker."""
    mandate_id = mandate.get("mandate_id")
    if not isinstance(mandate_id, str):
        raise BrokerError("mandate_id missing")
    target = home.mandate_path(mandate_id)
    body = (json.dumps(mandate, indent=2, sort_keys=True) + "\n").encode()
    tmp = home.mandates_dir / f".submit-{os.getpid()}-{threading.get_ident()}.tmp"
    write_private_file(tmp, body)
    try:
        m = load_verified_mandate(tmp, home.trusted_keys_dir, audience=home.instance_id(), require_scope=True)
        if target.exists():
            if target.read_bytes() != body:
                raise BrokerError(f"a different mandate {mandate_id} already exists; mandates are immutable")
        else:
            os.link(tmp, target)  # fails if it appeared meanwhile: never overwrite
    finally:
        tmp.unlink(missing_ok=True)
    return {"mandate_id": m.mandate_id, "agent": m.agent, "server": m.server, "expires_at": m.raw["expires_at"]}


def handle_connection(home: Home, conn: socket.socket) -> None:
    rfile, wfile = conn.makefile("rb"), conn.makefile("wb")
    log = DecisionLog(home.audit_path)
    uid: int | None = None
    op = "connect"
    try:
        uid, pid = peer_credentials(conn)
        conn.settimeout(HELLO_TIMEOUT)
        line = rfile.readline(MAX_HELLO + 1)
        conn.settimeout(None)
        if not line or len(line) > MAX_HELLO:
            raise BrokerError("missing or oversized hello")
        hello = strict_loads(line)
        if isinstance(hello, dict) and "op" in hello:
            op = str(hello["op"])[:32]
            reply = admin_op(home, uid, hello)
            with contextlib.suppress(AgentTrustError):
                log.append(
                    {
                        "event": "broker_op",
                        "op": op,
                        "peer_uid": uid,
                        **{k: v for k, v in reply.items() if k in ("mandate_id", "revoked_issued_before")},
                    }
                )
            _send_line(wfile, reply)
            conn.close()
            return
        if not isinstance(hello, dict) or set(hello) - {"server", "agent"}:
            raise BrokerError('hello must be {"server": str, "agent": str (optional)} or {"op": ...}')
        agent = select_identity(load_grants(home), uid, hello.get("server"), hello.get("agent"))
        server = hello["server"]
        profile = home.server(server)
        argv = profile.argv()  # pinned files checked before anything is promised to the client
        mandate_path = find_current_mandate(home, agent, server, broker=True)
        authorizer = Authorizer.from_home(home, mandate_path, TrustedContext(agent, server))
        env, minted = profile.launch_env(session_for(authorizer.mandate))
    except (AgentTrustError, OSError, ValueError) as exc:
        with contextlib.suppress(AgentTrustError):
            log.append({"event": "broker_refused", "op": op, "peer_uid": uid, "detail": str(exc)[:300]})
        with contextlib.suppress(OSError):
            _send_line(wfile, {"error": str(exc)[:300]})
        conn.close()
        return
    with contextlib.suppress(AgentTrustError):
        authorizer.record_event({"event": "broker_client", "peer_uid": uid, "peer_pid": pid})
    _send_line(wfile, {"ok": True, "agent": agent, "server": server, "mandate_id": authorizer.mandate.mandate_id})
    proxy = McpProxy(
        authorizer,
        argv,
        env=env,
        cwd=profile.cwd,
        client_in=rfile,
        client_out=wfile,
    )
    try:
        proxy.run()
    finally:
        conn.close()
        _revoke(minted)  # also unblocks the proxy's client reader if the downstream side ended first


def serve_socket(home: Home, path: pathlib.Path) -> None:
    """Accept connections forever, one proxy thread per connection."""
    load_grants(home)  # refuse to start without a valid mapping
    _accept_forever(path, "broker", lambda conn: handle_connection(home, conn))


def _accept_forever(path: pathlib.Path, label: str, handler: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        if not stat.S_ISSOCK(os.lstat(path).st_mode):
            raise BrokerError(f"{path} exists and is not a socket")
        path.unlink()
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    # Bind under a temporary name and rename once listening: the path never shows a socket that
    # still refuses connections (bind happens before listen).
    tmp = path.with_name(f".{path.name}.{os.getpid()}")
    tmp.unlink(missing_ok=True)
    listener.bind(str(tmp))
    listener.listen(16)
    # Anyone may connect; authorization is the kernel-reported uid, checked per connection.
    os.chmod(tmp, 0o666)  # noqa: S103 - access control is the per-connection peer uid check
    os.replace(tmp, path)
    print(f"[agenttrust] {label} listening on {path}", file=sys.stderr, flush=True)
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=handler, args=(conn,), daemon=True).start()


# ------------------------------------------------------------- tools host (B2)
def serve_host(home: Home, path: pathlib.Path, allowed_uids: set[int]) -> None:
    """Run downstream servers as this (tools) user for the broker only.

    Holds the server profiles and their credentials; the broker never sees them.
    The broker reaches it with its ordinary `agenttrust connect --socket <this> --server X` profile.
    """
    if not allowed_uids:
        raise BrokerError("the tools host needs at least one allowed uid (the broker)")
    home.servers()  # refuse to start on a broken config
    _accept_forever(path, "tools host", lambda conn: handle_host_connection(home, conn, allowed_uids))


def _recv_line(conn: socket.socket) -> bytes:
    """Read the hello byte by byte: nothing may be read ahead, the socket becomes the server's stdio."""
    line = b""
    while not line.endswith(b"\n"):
        b = conn.recv(1)
        if not b or len(line) >= 4096:
            raise BrokerError("missing or oversized hello")
        line += b
    return line


def handle_host_connection(home: Home, conn: socket.socket, allowed_uids: set[int]) -> None:
    import subprocess

    try:
        uid, _ = peer_credentials(conn)
        if uid not in allowed_uids:
            raise BrokerError(f"uid {uid} is not allowed to reach the tools host")
        conn.settimeout(HELLO_TIMEOUT)
        hello = strict_loads(_recv_line(conn))
        conn.settimeout(None)  # back to blocking before the fd is handed to the server
        if (
            not isinstance(hello, dict)
            or set(hello) - {"server", "session"}
            or not isinstance(hello.get("server"), str)
        ):
            raise BrokerError('hello must be {"server": str, "session": {...} (optional)}')
        # The session (mandate id, expiry, credential scope) comes from the broker, the only allowed peer.
        session = validate_session(hello["session"]) if "session" in hello else None
        profile = home.server(hello["server"])
        argv = profile.argv()
        env, minted = profile.launch_env(session)
    except (AgentTrustError, OSError, ValueError) as exc:
        print(f"[agenttrust] tools host refused: {exc}", file=sys.stderr, flush=True)
        with contextlib.suppress(OSError):
            conn.sendall((json.dumps({"error": str(exc)[:300]}) + "\n").encode())
        conn.close()
        return
    conn.sendall(
        (json.dumps({"ok": True, "agent": "tools-host", "server": profile.name, "mandate_id": "-"}) + "\n").encode()
    )
    try:
        proc = subprocess.Popen(argv, stdin=conn.fileno(), stdout=conn.fileno(), env=env, cwd=profile.cwd)
    except OSError as exc:
        _revoke(minted)
        print(f"[agenttrust] tools host cannot start {profile.name!r}: {exc}", file=sys.stderr, flush=True)
        conn.close()
        return
    print(
        f"[agenttrust] tools host started {profile.name!r} (pid {proc.pid}) for uid {uid}", file=sys.stderr, flush=True
    )
    conn.close()  # the server holds its own copy of the socket
    proc.wait()
    _revoke(minted)


def _revoke(minted: Any) -> None:
    if minted and minted.revoke:
        try:
            minted.revoke()
        except AgentTrustError as exc:
            print(f"[agenttrust] could not revoke a session credential: {exc}", file=sys.stderr, flush=True)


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
    if os.environ.get(SESSION_ENV):  # set by the broker when this shim reaches a tools host
        hello["session"] = json.loads(os.environ[SESSION_ENV])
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


def remote(path: str, request: dict[str, Any]) -> dict[str, Any]:
    """Send one operation to the broker and return its JSON answer."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.connect(path)
        conn.sendall((json.dumps(request) + "\n").encode())
        line = conn.makefile("rb").readline(MAX_HELLO)
    try:
        return json.loads(line or b"{}")
    except ValueError:
        return {"error": "malformed answer from broker"}
