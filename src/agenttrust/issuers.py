"""Issuer scopes (0.3.0 milestone B3).

``<home>/issuers.json`` limits what each trusted key may grant::

    {"version": 1, "issuers": {"ed25519:d3c1...": {
        "principal": "human:alice", "agents": ["claude-code"], "servers": ["demo-fs"],
        "max_ttl": "8h", "not_after": "2027-06-30T00:00:00Z"}}}

A mandate signed by a scoped key must name that principal as issuer, grant
only listed agents and servers, stay within max_ttl, and be issued before
not_after. The broker requires a scope for every key it accepts mandates
from; ``serve`` mode enforces a scope when one exists.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import json
import pathlib
from typing import Any

from .canonical import strict_loads
from .errors import ConfigError, PolicyError, SignatureError
from .fsutil import atomic_write
from .mandate import Mandate
from .timeutil import parse_duration, parse_time


@dataclasses.dataclass(frozen=True)
class IssuerScope:
    principal: str
    agents: frozenset[str]
    servers: frozenset[str]
    max_ttl: dt.timedelta
    not_after: dt.datetime | None


def _parse(key_id: str, raw: Any) -> IssuerScope:
    if not isinstance(raw, dict) or set(raw) - {"principal", "agents", "servers", "max_ttl", "not_after"}:
        raise ConfigError(f"issuers.json: invalid scope for {key_id}")
    principal, agents, servers = raw.get("principal"), raw.get("agents"), raw.get("servers")
    if not isinstance(principal, str) or not principal:
        raise ConfigError(f"issuers.json: {key_id} needs a principal")
    for name, value in (("agents", agents), ("servers", servers)):
        if not isinstance(value, list) or not value or not all(isinstance(v, str) and v for v in value):
            raise ConfigError(f"issuers.json: {key_id}.{name} must be a non-empty list of strings")
    try:
        max_ttl = parse_duration(raw.get("max_ttl", ""))
        not_after = parse_time(raw["not_after"], "not_after") if "not_after" in raw else None
    except PolicyError as exc:
        raise ConfigError(f"issuers.json: {key_id}: {exc}") from exc
    return IssuerScope(principal, frozenset(agents), frozenset(servers), max_ttl, not_after)


def load_scopes(home_root: pathlib.Path) -> dict[str, IssuerScope]:
    path = home_root / "issuers.json"
    if not path.exists():
        return {}
    try:
        doc = strict_loads(path.read_bytes())
    except (OSError, PolicyError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("version") != 1 or not isinstance(doc.get("issuers"), dict):
        raise ConfigError(f"{path} has an unexpected format")
    return {k: _parse(k, v) for k, v in doc["issuers"].items()}


def check_scope(mandate: Mandate, key_id: str, scopes: dict[str, IssuerScope], *, required: bool) -> None:
    scope = scopes.get(key_id)
    if scope is None:
        if required:
            raise SignatureError(f"key {key_id} has no issuer scope; this broker only accepts scoped issuers")
        return
    if mandate.issuer != scope.principal:
        raise SignatureError(f"issuer {mandate.issuer!r} does not match the key's principal {scope.principal!r}")
    if mandate.agent not in scope.agents:
        raise SignatureError(f"issuer scope does not cover agent {mandate.agent!r}")
    if mandate.server not in scope.servers:
        raise SignatureError(f"issuer scope does not cover server {mandate.server!r}")
    if mandate.expires_at - mandate.not_before > scope.max_ttl:
        raise SignatureError("mandate validity exceeds the issuer's max_ttl")
    if scope.not_after is not None and mandate.issued_at > scope.not_after:
        raise SignatureError("issuer key scope expired before this mandate was issued")


def trust_issuer(home_root: pathlib.Path, pub_pem: bytes, scope: dict[str, Any]) -> str:
    """Add a public key to the trust store with a scope. Returns its key id."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    from .signing import key_id_for

    try:
        key = serialization.load_pem_public_key(pub_pem)
    except ValueError as exc:
        raise ConfigError(f"not a PEM public key: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise ConfigError("issuer keys must be Ed25519")
    key_id = key_id_for(key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    _parse(key_id, scope)  # validate before writing anything
    path = home_root / "issuers.json"
    doc = json.loads(path.read_bytes()) if path.exists() else {"version": 1, "issuers": {}}
    doc["issuers"][key_id] = scope
    atomic_write(path, (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode())
    atomic_write(home_root / "trusted_keys" / f"{key_id.replace(':', '_')}.pub", pub_pem, mode=0o644)
    return key_id
