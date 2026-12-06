"""Local AgentTrust home directory and configuration.

Layout (default ``~/.agenttrust``, override with ``AGENTTRUST_HOME`` or ``--home``)::

    config.toml                 issuer principal and downstream server profiles
    keys/issuer_ed25519.key     issuer private key (0600)
    keys/issuer_ed25519.pub
    trusted_keys/*.pub          public keys whose mandates are accepted
    mandates/<mandate_id>.json  issued, signed mandates
    revocations.json            revoked mandate ids
    audit/decisions.jsonl       hash-chained decision log

This directory is part of the trusted computing base: an agent that can
write here can grant itself permissions. Keep it outside every agent's
reachable file system (see docs/THREAT_MODEL.md).
"""

from __future__ import annotations

import dataclasses
import getpass
import hashlib
import json
import os
import pathlib
import socket
import sys
import tomllib
from typing import Any

from .canonical import strict_loads
from .errors import ConfigError, PolicyError
from .fsutil import atomic_write, ensure_private_dir

CONFIG_VERSION = 1
# Broker-mode locations (`agenttrust broker install`). macOS has no /run, /var/lib or writable /srv.
MACOS = sys.platform == "darwin"
BROKER_SOCKET = "/Library/AgentTrust/run/broker/agent.sock" if MACOS else "/run/agenttrust/agent.sock"
TOOLS_SOCKET = "/Library/AgentTrust/run/tools/tools.sock" if MACOS else "/run/agenttrust-tools/tools.sock"
_SAFE_ENV = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "COMSPEC",
    "PATHEXT",
    "WINDIR",
    "APPDATA",
    "LOCALAPPDATA",
    "USERPROFILE",
)


def default_home() -> pathlib.Path:
    env = os.environ.get("AGENTTRUST_HOME")
    return pathlib.Path(env).expanduser() if env else pathlib.Path.home() / ".agenttrust"


@dataclasses.dataclass(frozen=True)
class ServerProfile:
    name: str
    command: str
    args: tuple[str, ...]
    env: dict[str, str]
    inherit_env: bool
    cwd: str | None
    pins: dict[str, str] = dataclasses.field(default_factory=dict)  # file path -> sha256 hex
    credentials: dict[str, Any] | None = None  # credential spec minted per session (credentials.py)

    def launch_env(self, session: dict[str, Any] | None = None) -> tuple[dict[str, str], Any]:
        """Environment for one launch: minimal env, session info, and a freshly minted credential.

        Returns (env, minted); call ``minted.revoke()`` (if any) when the session ends.
        """
        from .credentials import SESSION_ENV, mint

        env = self.process_env()
        if session is not None:
            env[SESSION_ENV] = json.dumps(session)  # forwarded by `agenttrust connect` to a tools host
        minted = mint(self.credentials, session) if self.credentials else None
        if minted:
            env.update(minted.env)
        return env, minted

    def argv(self) -> list[str]:
        """Command line to launch, after checking every pinned file (fail closed)."""
        for path, expected in self.pins.items():
            try:
                actual = hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
            except OSError as exc:
                raise ConfigError(f"server {self.name!r}: pinned file {path} unreadable: {exc}") from exc
            if actual != expected:
                raise ConfigError(f"server {self.name!r}: pinned file {path} changed; refusing to launch")
        return [self.command, *self.args]

    def process_env(self) -> dict[str, str]:
        """Environment for the downstream process.

        By default only a minimal allowlist of variables is inherited, so the
        agent runtime's environment (which may hold unrelated credentials) is
        not passed to the downstream server.
        """
        if self.inherit_env:
            base = dict(os.environ)
        else:
            base = {k: v for k, v in os.environ.items() if k in _SAFE_ENV}
        base.update(self.env)
        return base


def _toml_str(value: str) -> str:
    # A JSON string literal is a valid TOML basic string for these characters.
    return json.dumps(value, ensure_ascii=False).replace("\\/", "/")


def _toml_key(value: str) -> str:
    if value and all(c.isalnum() or c in "-_" for c in value):
        return value
    return _toml_str(value)


class Home:
    def __init__(self, root: pathlib.Path | None = None):
        self.root = (root or default_home()).expanduser().resolve()

    # Paths -------------------------------------------------------------
    @property
    def config_path(self) -> pathlib.Path:
        return self.root / "config.toml"

    @property
    def private_key_path(self) -> pathlib.Path:
        return self.root / "keys" / "issuer_ed25519.key"

    @property
    def public_key_path(self) -> pathlib.Path:
        return self.root / "keys" / "issuer_ed25519.pub"

    @property
    def trusted_keys_dir(self) -> pathlib.Path:
        return self.root / "trusted_keys"

    @property
    def mandates_dir(self) -> pathlib.Path:
        return self.root / "mandates"

    @property
    def revocations_path(self) -> pathlib.Path:
        return self.root / "revocations.json"

    @property
    def audit_path(self) -> pathlib.Path:
        return self.root / "audit" / "decisions.jsonl"

    def instance_id(self) -> str:
        """Random id naming this home as a mandate audience (created by init)."""
        try:
            return (self.root / "instance_id").read_text().strip()
        except OSError as exc:
            raise ConfigError("instance_id missing; run 'agenttrust init'") from exc

    def exists(self) -> bool:
        return self.config_path.is_file()

    # Config ------------------------------------------------------------
    def load_config(self) -> dict[str, Any]:
        try:
            with open(self.config_path, "rb") as fh:
                cfg = tomllib.load(fh)
        except FileNotFoundError as exc:
            raise ConfigError(f"{self.config_path} not found; run 'agenttrust init'") from exc
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ConfigError(f"cannot parse {self.config_path}: {exc}") from exc
        if cfg.get("version") != CONFIG_VERSION:
            raise ConfigError(f"unsupported config version {cfg.get('version')!r}")
        issuer = cfg.get("issuer", {})
        if not isinstance(issuer, dict) or not isinstance(issuer.get("principal"), str):
            raise ConfigError("config.toml: [issuer] principal is required")
        servers = cfg.get("servers", {})
        if not isinstance(servers, dict):
            raise ConfigError("config.toml: [servers] must be a table")
        return cfg

    def issuer_principal(self) -> str:
        return self.load_config()["issuer"]["principal"]

    def server(self, name: str) -> ServerProfile:
        servers = self.load_config().get("servers", {})
        raw = servers.get(name)
        if not isinstance(raw, dict):
            known = ", ".join(sorted(servers)) or "none"
            raise ConfigError(
                f"unknown server profile {name!r} (configured: {known}); add one with 'agenttrust server add'"
            )
        return self._with_credentials(_parse_server(name, raw))

    def _with_credentials(self, profile: ServerProfile) -> ServerProfile:
        from .credentials import load_spec

        return dataclasses.replace(profile, credentials=load_spec(self.root, profile.name))

    def servers(self) -> dict[str, ServerProfile]:
        return {n: _parse_server(n, raw) for n, raw in self.load_config().get("servers", {}).items()}

    def write_config(self, cfg: dict[str, Any]) -> None:
        lines = [
            "# AgentTrust local configuration. Keep this file out of reach of agents.",
            f"version = {CONFIG_VERSION}",
            "",
            "[issuer]",
            f"principal = {_toml_str(cfg['issuer']['principal'])}",
        ]
        for name, srv in sorted(cfg.get("servers", {}).items()):
            lines += ["", f"[servers.{_toml_key(name)}]", f"command = {_toml_str(srv['command'])}"]
            lines.append("args = [" + ", ".join(_toml_str(a) for a in srv.get("args", [])) + "]")
            if srv.get("cwd"):
                lines.append(f"cwd = {_toml_str(srv['cwd'])}")
            lines.append(f"inherit_env = {'true' if srv.get('inherit_env') else 'false'}")
            pins = srv.get("pins") or {}
            if pins:
                lines.append(f"[servers.{_toml_key(name)}.pins]")
                lines += [f"{_toml_str(k)} = {_toml_str(v)}" for k, v in sorted(pins.items())]
            env = srv.get("env") or {}
            if env:
                lines.append(f"[servers.{_toml_key(name)}.env]")
                lines += [f"{_toml_key(k)} = {_toml_str(v)}" for k, v in sorted(env.items())]
        atomic_write(self.config_path, ("\n".join(lines) + "\n").encode("utf-8"))
        self.load_config()  # make sure what we wrote parses

    def add_server(
        self,
        name: str,
        command: str,
        args: list[str],
        *,
        env: dict[str, str] | None = None,
        inherit_env: bool = False,
        cwd: str | None = None,
        pins: list[str] | None = None,
    ) -> None:
        cfg = self.load_config()
        servers = dict(cfg.get("servers", {}))
        servers[name] = {
            "command": command,
            "args": list(args),
            "env": env or {},
            "inherit_env": inherit_env,
            "cwd": cwd,
            "pins": {
                str(pathlib.Path(p).resolve()): hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
                for p in pins or []
            },
        }
        _parse_server(name, servers[name])
        cfg["servers"] = servers
        self.write_config(cfg)

    # Initialization ----------------------------------------------------
    def initialize(
        self, principal: str | None = None, *, recover_revocations: bool = False, issuer_key: bool = True
    ) -> list[str]:
        """Create the home directory, issuer key, trust store and empty state.

        Idempotent: existing keys and state are never overwritten.

        Revocation state is only ever created *empty* for a brand-new home
        (no trusted key existed before this call). For an existing home whose
        ``revocations.json`` is missing (or corrupt, with
        ``recover_revocations=True``), it is rebuilt in one atomic step that
        revokes every mandate issued up to now; see RevocationStore.recover.

        Returns a list of human-readable actions taken.
        """
        from .revocation import RevocationStore
        from .signing import IssuerKey

        actions: list[str] = []
        ensure_private_dir(self.root)
        for sub in ("keys", "trusted_keys", "mandates", "audit"):
            ensure_private_dir(self.root / sub)
        brand_new = not any(self.trusted_keys_dir.glob("*.pub")) and not self.private_key_path.exists()
        if not self.config_path.exists():
            self.write_config({"issuer": {"principal": principal or default_principal()}, "servers": {}})
            actions.append(f"created {self.config_path}")
        no_key_marker = self.root / "no_issuer_key"
        if not issuer_key and not no_key_marker.exists():
            if self.private_key_path.exists():
                raise ConfigError(f"{self.private_key_path} exists; remove it before declaring a key-less home")
            no_key_marker.write_text("This home must not hold an issuer private key (broker mode).\n")
            actions.append("no issuer key in this home (mandates are issued elsewhere and submitted)")
        if not (self.root / "instance_id").exists():
            from .signing import random_mandate_id

            (self.root / "instance_id").write_text(random_mandate_id().replace("mdt_", "brk_") + "\n")
            actions.append(f"instance id {self.instance_id()}")
        if not self.private_key_path.exists() and not no_key_marker.exists():
            key = IssuerKey.generate()
            key.save(self.private_key_path, self.public_key_path)
            trusted = self.trusted_keys_dir / f"{key.key_id.replace(':', '_')}.pub"
            trusted.write_bytes(self.public_key_path.read_bytes())
            actions.append(f"generated issuer key {key.key_id}")
        store = RevocationStore(self.revocations_path)
        if brand_new and not any(self.mandates_dir.glob("*.json")):
            if store.create_empty():
                actions.append(f"created {self.revocations_path}")
        elif not self.revocations_path.exists() or recover_revocations:
            known = [p.stem for p in self.iter_mandate_files()]
            cutoff = store.recover(known, reason="revocation state was missing or corrupt at init")
            if cutoff:
                actions.append(
                    f"recovered {self.revocations_path}: every mandate issued at or before {cutoff} is revoked "
                    f"({len(known)} listed); issue new mandates"
                )
        return actions

    # Mandates ----------------------------------------------------------
    def mandate_path(self, mandate_id: str) -> pathlib.Path:
        if "/" in mandate_id or "\\" in mandate_id or mandate_id.startswith("."):
            raise PolicyError("invalid mandate id")
        return self.mandates_dir / f"{mandate_id}.json"

    def resolve_mandate_file(self, ref: str) -> pathlib.Path:
        """Accept a mandate id (looked up in the home) or a file path."""
        candidate = pathlib.Path(ref).expanduser()
        if candidate.suffix == ".json" and candidate.is_file():
            return candidate
        path = self.mandate_path(ref)
        if not path.is_file():
            raise ConfigError(f"mandate {ref!r} not found in {self.mandates_dir} and not a .json file")
        return path

    def iter_mandate_files(self) -> list[pathlib.Path]:
        if not self.mandates_dir.is_dir():
            return []
        return sorted(self.mandates_dir.glob("*.json"))


def _parse_server(name: str, raw: dict[str, Any]) -> ServerProfile:
    command = raw.get("command")
    args = raw.get("args", [])
    env = raw.get("env", {}) or {}
    if not isinstance(command, str) or not command:
        raise ConfigError(f"server {name!r}: command must be a non-empty string")
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise ConfigError(f"server {name!r}: args must be a list of strings")
    if not isinstance(env, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items()):
        raise ConfigError(f"server {name!r}: env must map strings to strings")
    cwd = raw.get("cwd")
    if cwd is not None and not isinstance(cwd, str):
        raise ConfigError(f"server {name!r}: cwd must be a string")
    pins = raw.get("pins", {}) or {}
    if not isinstance(pins, dict) or not all(
        isinstance(k, str) and isinstance(v, str) and len(v) == 64 for k, v in pins.items()
    ):
        raise ConfigError(f"server {name!r}: pins must map file paths to sha256 hex digests")
    return ServerProfile(
        name, command, tuple(args), dict(env), bool(raw.get("inherit_env", False)), cwd or None, dict(pins)
    )


def default_principal() -> str:
    try:
        user = getpass.getuser()
    except (OSError, KeyError):  # pragma: no cover
        user = "user"
    return f"local:{user}@{socket.gethostname() or 'localhost'}"


def load_policy_file(path: pathlib.Path) -> dict[str, Any]:
    """Load a structured policy file (.json or .toml)."""
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read policy file {path}: {exc}") from exc
    if path.suffix == ".toml":
        try:
            return tomllib.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            raise PolicyError(f"invalid TOML policy: {exc}") from exc
    return strict_loads(data)
