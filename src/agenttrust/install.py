"""One-command broker setup on Linux (run as root).

``agenttrust broker install`` creates the two service users, their key-less
homes, the systemd units and the uid mapping, then starts both services.
``agenttrust broker add-server`` registers a server on both sides at once
(tools host: real command, credentials, pins; broker: the connect shim).
``agenttrust broker allow`` maps an OS user to an agent identity.

Validated by tools/boundary-checks/broker_isolation.sh, which uses these
commands (CI: under systemd).
"""

from __future__ import annotations

import json
import os
import pathlib
import pwd
import shutil
import subprocess
import sys
import tomllib
from typing import Any

from .config import BROKER_SOCKET, MACOS, TOOLS_SOCKET
from .errors import ConfigError

BROKER_USER, TOOLS_USER = "agenttrust", "agenttrust-tools"
BASE = pathlib.Path("/Library/AgentTrust")  # macOS layout; LOG_DIR/DAEMON_DIR are only used there
LOG_DIR, DAEMON_DIR = BASE / "log", pathlib.Path("/Library/LaunchDaemons")
if MACOS:
    BROKER_ROOT, TOOLS_ROOT = BASE / "broker", BASE / "tools"
else:
    BROKER_ROOT, TOOLS_ROOT = pathlib.Path("/var/lib/agenttrust"), pathlib.Path("/var/lib/agenttrust-tools")
BROKER_HOME, TOOLS_HOME = BROKER_ROOT / "home", TOOLS_ROOT / "home"
UNIT_DIR = pathlib.Path("/etc/systemd/system")
LABELS = {"tools": "dev.agenttrust.tools", "broker": "dev.agenttrust.broker"}

_HARDENING = """UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
Restart=on-failure"""


def units(exe: str, tools_writable: list[str]) -> dict[str, str]:
    writable = "".join(f"ReadWritePaths={p}\n" for p in tools_writable)
    return {
        "agenttrust-tools.service": f"""[Unit]
Description=AgentTrust tools host (downstream MCP servers and their credentials)
Before=agenttrustd.service

[Service]
User={TOOLS_USER}
Group={TOOLS_USER}
ExecStart={exe} --home {TOOLS_HOME} host --socket {TOOLS_SOCKET} --allow-user {BROKER_USER}
StateDirectory=agenttrust-tools
StateDirectoryMode=0700
RuntimeDirectory=agenttrust-tools
RuntimeDirectoryMode=0755
{writable}{_HARDENING}

[Install]
WantedBy=multi-user.target
""",
        "agenttrustd.service": f"""[Unit]
Description=AgentTrust broker (MCP enforcement behind an authenticated Unix socket)
After=agenttrust-tools.service

[Service]
User={BROKER_USER}
Group={BROKER_USER}
ExecStart={exe} --home {BROKER_HOME} broker --socket {BROKER_SOCKET}
StateDirectory=agenttrust
StateDirectoryMode=0700
RuntimeDirectory=agenttrust
RuntimeDirectoryMode=0755
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
{_HARDENING}

[Install]
WantedBy=multi-user.target
""",
    }


def _run(*cmd: str, quiet: bool = False) -> None:
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL if quiet else None)


def _as(user: str, *cmd: str, quiet: bool = False) -> None:
    if MACOS:
        _run("sudo", "-u", user, "-H", "--", *cmd, quiet=quiet)
    else:
        _run("runuser", "-u", user, "--", *cmd, quiet=quiet)


def _create_user(name: str) -> None:
    if not MACOS:
        _run("useradd", "--system", "--create-home", "--shell", "/usr/sbin/nologin", name)
        return
    used: set[int] = set()
    for kind, attr in (("/Users", "UniqueID"), ("/Groups", "PrimaryGroupID")):
        out = subprocess.run(["dscl", ".", "-list", kind, attr], capture_output=True, text=True, check=True).stdout
        used |= {int(f[-1]) for f in (line.split() for line in out.splitlines()) if f and f[-1].isdigit()}
    num = str(next(i for i in range(400, 500) if i not in used))  # hidden service-account range
    for path, attrs in (
        (f"/Groups/{name}", [("PrimaryGroupID", num)]),
        (
            f"/Users/{name}",
            [
                ("UniqueID", num),
                ("PrimaryGroupID", num),
                ("UserShell", "/usr/bin/false"),
                ("NFSHomeDirectory", "/var/empty"),
                ("IsHidden", "1"),
            ],
        ),
    ):
        _run("dscl", ".", "-create", path)
        for key, value in attrs:
            _run("dscl", ".", "-create", path, key, value)
    _run("dscacheutil", "-flushcache")


def launchd_jobs(exe: str) -> dict[str, dict[str, Any]]:
    def job(key: str, user: str, args: list[str]) -> dict[str, Any]:
        return {
            "Label": LABELS[key],
            "UserName": user,
            "GroupName": user,
            "ProgramArguments": [exe, *args],
            "RunAtLoad": True,
            "KeepAlive": True,
            "Umask": 0o077,
            "StandardErrorPath": str(LOG_DIR / f"{key}.log"),
        }

    return {
        "tools": job(
            "tools",
            TOOLS_USER,
            ["--home", str(TOOLS_HOME), "host", "--socket", TOOLS_SOCKET, "--allow-user", BROKER_USER],
        ),
        "broker": job("broker", BROKER_USER, ["--home", str(BROKER_HOME), "broker", "--socket", BROKER_SOCKET]),
    }


def _exe() -> str:
    exe = shutil.which("agenttrust") or sys.argv[0]
    path = pathlib.Path(exe).absolute()
    # Check the path as given and resolved: a symlink from /opt into /home is just as unreachable.
    if any(str(q).startswith(p) for q in (path, path.resolve()) for p in ("/home/", "/root/", "/Users/")):
        raise ConfigError(
            f"{path} is under a home directory, which the services cannot reach (ProtectHome); "
            "install AgentTrust in /opt/agenttrust/venv"
        )
    return str(pathlib.Path(exe).absolute())


def _require_root() -> None:
    if sys.platform not in ("linux", "darwin"):
        raise ConfigError("broker install supports Linux and macOS")
    if os.geteuid() != 0:
        raise ConfigError("run as root (sudo)")


def install(
    agent_user: str | None, agent: str, servers: list[str], tools_writable: list[str], start: bool
) -> list[str]:
    _require_root()
    exe = _exe()
    done = []
    for user in (BROKER_USER, TOOLS_USER):
        try:
            pwd.getpwnam(user)
        except KeyError:
            _create_user(user)
            done.append(f"created user {user}")
    for root, user, home in ((BROKER_ROOT, BROKER_USER, BROKER_HOME), (TOOLS_ROOT, TOOLS_USER, TOOLS_HOME)):
        root.mkdir(parents=True, exist_ok=True)
        shutil.chown(root, user, user)
        root.chmod(0o700)
        _as(user, exe, "--home", str(home), "init", "--no-issuer-key", quiet=True)
    done.append(f"key-less homes {BROKER_HOME} and {TOOLS_HOME}")
    if agent_user:
        allow(agent_user, agent, servers)
        done.append(f"mapped OS user {agent_user} to agent {agent!r}")
    _write_broker_toml(_broker_toml())  # the broker refuses to start without one
    if MACOS:
        return done + _install_launchd(exe, start)
    for name, text in units(exe, tools_writable).items():
        (UNIT_DIR / name).write_text(text)
    done.append("systemd units agenttrust-tools.service, agenttrustd.service")
    if start:
        _run("systemctl", "daemon-reload")
        _run("systemctl", "enable", "--now", "agenttrust-tools.service", "agenttrustd.service")
        done.append("services enabled and started")
    return done


def _install_launchd(exe: str, start: bool) -> list[str]:
    """launchd has no systemd-style sandbox: on macOS the boundary is the separate users only."""
    import plistlib

    LOG_DIR.mkdir(parents=True, exist_ok=True)
    for key, user, sock in (("tools", TOOLS_USER, TOOLS_SOCKET), ("broker", BROKER_USER, BROKER_SOCKET)):
        run_dir = pathlib.Path(sock).parent
        run_dir.mkdir(parents=True, exist_ok=True)
        shutil.chown(run_dir, user, user)
        run_dir.chmod(0o755)
        log = LOG_DIR / f"{key}.log"
        log.touch()
        shutil.chown(log, user, user)
        log.chmod(0o600)
    done = []
    for key, job in launchd_jobs(exe).items():
        plist = DAEMON_DIR / f"{LABELS[key]}.plist"
        plist.write_bytes(plistlib.dumps(job))
        plist.chmod(0o644)
        if start:
            subprocess.run(["launchctl", "bootout", f"system/{LABELS[key]}"], capture_output=True)
            _run("launchctl", "bootstrap", "system", str(plist))
    done.append(f"launchd daemons {', '.join(LABELS.values())}" + (" started" if start else ""))
    return done


def _toml_list(values: list[Any]) -> str:
    return "[" + ", ".join(json.dumps(v) for v in values) + "]"


def _write_broker_toml(doc: dict[str, Any]) -> None:
    lines = [f"revokers = {_toml_list(sorted(set(doc.get('revokers', []))))}", ""]
    for c in doc.get("clients", []):
        lines += [
            "[[clients]]",
            f"uid = {c['uid']}",
            f"agent = {json.dumps(c['agent'])}",
            f"servers = {_toml_list(sorted(set(c['servers'])))}",
            "",
        ]
    path = BROKER_HOME / "broker.toml"
    tmp = path.with_suffix(".tmp")
    tmp.write_text("\n".join(lines))
    shutil.chown(tmp, BROKER_USER, BROKER_USER)
    tmp.chmod(0o600)
    os.replace(tmp, path)


def _broker_toml() -> dict[str, Any]:
    path = BROKER_HOME / "broker.toml"
    return tomllib.loads(path.read_text()) if path.exists() else {}


def allow(user: str, agent: str, servers: list[str], revoker: bool = False) -> None:
    """Map an OS user to an agent identity (or make it a revoker). Merges with existing entries."""
    _require_root()
    uid = pwd.getpwnam(user).pw_uid if not user.isdigit() else int(user)
    doc = _broker_toml()
    if revoker:
        doc["revokers"] = [*doc.get("revokers", []), uid]
    else:
        clients = doc.setdefault("clients", [])
        entry = next((c for c in clients if c["uid"] == uid and c["agent"] == agent), None)
        if entry is None:
            clients.append({"uid": uid, "agent": agent, "servers": list(servers)})
        else:
            entry["servers"] = [*entry["servers"], *servers]
    _write_broker_toml(doc)


def add_server(name: str, command: list[str], env: list[str], pins: list[str]) -> None:
    """Register a server on the tools host (real command) and on the broker (connect shim)."""
    _require_root()
    if not command:
        raise ConfigError("give the server command after '--'")
    exe = _exe()
    opts = [x for e in env for x in ("--env", e)] + [x for p in pins for x in ("--pin", p)]
    _as(TOOLS_USER, exe, "--home", str(TOOLS_HOME), "server", "add", name, *opts, "--", *command)
    _as(
        BROKER_USER,
        exe,
        "--home",
        str(BROKER_HOME),
        "server",
        "add",
        name,
        "--",
        exe,
        "connect",
        "--socket",
        TOOLS_SOCKET,
        "--server",
        name,
    )
