"""High-level operations shared by the CLI and the demo."""

from __future__ import annotations

import dataclasses
import datetime as dt
import json
import pathlib
from typing import Any

from .audit import DecisionLog
from .canonical import strict_loads
from .config import Home
from .errors import AgentTrustError, PolicyError
from .fsutil import write_private_file
from .mandate import Mandate, build_mandate, parse_mandate, tool_digest
from .revocation import RevocationStore
from .service import load_verified_mandate
from .signing import IssuerKey, load_trusted_keys, random_mandate_id, verify_mandate
from .timeutil import parse_duration, utcnow

DEFAULT_TTL = "1h"


def issue_mandate(
    home: Home,
    policy: dict[str, Any],
    *,
    ttl: str = DEFAULT_TTL,
    not_before: dt.datetime | None = None,
    now: dt.datetime | None = None,
    mandate_id: str | None = None,
    audience: str | None = None,
    pin_tools: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], pathlib.Path]:
    """Validate a policy, sign it as a mandate and store it in the home."""
    now = (now or utcnow()).replace(microsecond=0)
    start = (not_before or now).replace(microsecond=0)
    expires = start + parse_duration(ttl)
    doc = build_mandate(
        policy,
        mandate_id=mandate_id or random_mandate_id(),
        issuer=home.issuer_principal(),
        issued_at=now,
        not_before=start,
        expires_at=expires,
        audience=audience,
        tool_digests=pin_digests(policy, pin_tools) if pin_tools is not None else None,
    )
    signed = IssuerKey.load(home.private_key_path).sign(doc)
    path = home.mandate_path(signed["mandate_id"])
    write_private_file(path, (json.dumps(signed, indent=2, sort_keys=True) + "\n").encode("utf-8"), exclusive=True)
    with _quiet():
        DecisionLog(home.audit_path).append(
            {
                "event": "mandate_issued",
                "mandate_id": signed["mandate_id"],
                "agent": doc["subject"]["agent"],
                "server": doc["server"],
                "expires_at": doc["expires_at"],
            }
        )
    return signed, path


@dataclasses.dataclass
class MandateStatus:
    path: pathlib.Path
    mandate: Mandate | None
    signature: str  # "valid" | "invalid: ..." | "unsigned"
    state: str  # active | expired | not_yet_valid | revoked | invalid
    error: str = ""

    def as_dict(self) -> dict[str, Any]:
        m = self.mandate
        return {
            "path": str(self.path),
            "mandate_id": m.mandate_id if m else None,
            "agent": m.agent if m else None,
            "server": m.server if m else None,
            "issuer": m.issuer if m else None,
            "purpose": m.purpose if m else None,
            "not_before": m.raw.get("not_before") if m else None,
            "expires_at": m.raw.get("expires_at") if m else None,
            "signature": self.signature,
            "state": self.state,
            "error": self.error or None,
        }


def mandate_status(home: Home, path: pathlib.Path, now: dt.datetime | None = None) -> MandateStatus:
    now = now or utcnow()
    try:
        raw = strict_loads(path.read_bytes())
        mandate = parse_mandate(raw)
    except (OSError, AgentTrustError) as exc:
        return MandateStatus(path, None, "unknown", "invalid", str(exc))
    if raw.get("signature") is None:
        signature = "unsigned"
    else:
        try:
            signature = "valid (" + verify_mandate(raw, load_trusted_keys(home.trusted_keys_dir)) + ")"
        except AgentTrustError as exc:
            signature = f"INVALID: {exc}"
    try:
        revoked = RevocationStore(home.revocations_path).is_revoked(mandate.mandate_id, mandate.issued_at)
    except AgentTrustError as exc:
        return MandateStatus(path, mandate, signature, "invalid", str(exc))
    if not signature.startswith("valid"):
        state = "invalid"
    elif revoked:
        state = "revoked"
    elif now < mandate.not_before:
        state = "not_yet_valid"
    elif now >= mandate.expires_at:
        state = "expired"
    else:
        state = "active"
    return MandateStatus(path, mandate, signature, state)


def revoke(home: Home, mandate_ref: str, reason: str = "") -> tuple[str, bool]:
    """Revoke by id or file. The id does not need to exist locally (e.g. a leaked copy)."""
    mandate_id = mandate_ref
    candidate = pathlib.Path(mandate_ref).expanduser()
    if candidate.suffix == ".json" and candidate.is_file():
        mandate_id = parse_mandate(strict_loads(candidate.read_bytes())).mandate_id
    home.mandate_path(mandate_id)  # validates the id format
    changed = RevocationStore(home.revocations_path).revoke(mandate_id, reason=reason, by=home.issuer_principal())
    with _quiet():
        DecisionLog(home.audit_path).append(
            {"event": "mandate_revoked", "mandate_id": mandate_id, "reason": reason[:200]}
        )
    return mandate_id, changed


def pin_digests(policy: dict[str, Any], tools: list[dict[str, Any]]) -> dict[str, str]:
    """Digests of every tool the policy allows, from a tools/list snapshot."""
    by_name = {t.get("name"): t for t in tools if isinstance(t, dict)}
    granted = {r.get("tool") for r in policy.get("rules", []) if isinstance(r, dict) and r.get("effect") == "allow"}
    missing = sorted(str(g) for g in granted if g not in by_name)
    if missing:
        raise PolicyError(f"cannot pin: the server does not list granted tools {missing}")
    return {name: tool_digest(by_name[name]) for name in granted}


def fetch_tools(home: Home, server: str) -> list[dict[str, Any]]:
    """Start a server profile and return its tools/list, for pinning."""
    from .mcp.client import StdioMcpClient

    profile = home.server(server)
    # shortcut: first tools/list page only; a server that paginates makes pinning fail closed
    # (granted tool missing), follow nextCursor if one shows up.
    argv = profile.argv()
    env, minted = profile.launch_env()
    try:
        with StdioMcpClient(argv, env=env, cwd=profile.cwd) as c:
            c.initialize()
            return c.list_tools()
    finally:
        if minted and minted.revoke:
            minted.revoke()


def revoke_all(home: Home, reason: str = "") -> str:
    """Revoke every mandate issued until now, including ones not stored locally."""
    cutoff = RevocationStore(home.revocations_path).revoke_all_issued_before()
    with _quiet():
        DecisionLog(home.audit_path).append(
            {"event": "mandates_revoked_before", "cutoff": cutoff, "reason": reason[:200]}
        )
    return cutoff


def load_for_check(home: Home, ref: str) -> Mandate:
    return load_verified_mandate(home.resolve_mandate_file(ref), home.trusted_keys_dir)


def example_policy(agent: str = "claude-code", server: str = "demo-fs") -> dict[str, Any]:
    """A least-privilege policy for the synthetic demo file server."""
    return {
        "subject": {"agent": agent},
        "server": server,
        "purpose": "Demo: read the project docs and keep notes/TODO.md up to date. Nothing else.",
        "rules": [
            {"effect": "allow", "tool": "list_files", "description": "List the workspace root"},
            {
                "effect": "allow",
                "tool": "list_files",
                "arguments": {"path": {"path_under": "."}},
                "description": "List any workspace directory",
            },
            {
                "effect": "allow",
                "tool": "read_file",
                "arguments": {"path": {"path_one_of": ["README.md", "notes/TODO.md", "src/app.py"]}},
                "description": "Read the project docs and source",
            },
            {
                "effect": "allow",
                "tool": "write_file",
                "arguments": {"path": {"path_equals": "notes/TODO.md"}, "content": {"any": True}},
                "description": "Only the TODO list may be modified",
            },
            {
                "effect": "deny",
                "tool": "read_file",
                "arguments": {"path": {"path_equals": ".env.synthetic"}},
                "description": "Secrets files are never readable",
            },
            {"effect": "deny", "tool": "delete_directory", "description": "Destructive operations are never delegated"},
        ],
    }


PLACEHOLDER = "CHANGE_ME"


def draft_policy(tools: list[dict[str, Any]], agent: str, server: str) -> dict[str, Any]:
    """A starting policy from a tools/list snapshot. Read-only tools get an allow rule whose required
    arguments are CHANGE_ME (matches nothing until edited); destructive tools an explicit deny."""
    rules: list[dict[str, Any]] = []
    for tool in tools:
        name, ann = tool.get("name"), tool.get("annotations") or {}
        if not isinstance(name, str):
            continue
        required = (tool.get("inputSchema") or {}).get("required") or []
        if ann.get("readOnlyHint") is True:
            rule: dict[str, Any] = {"effect": "allow", "tool": name, "description": "read-only (server annotation)"}
            if required:
                rule["arguments"] = {arg: {"equals": PLACEHOLDER} for arg in required}
            rules.append(rule)
        elif ann.get("destructiveHint") is True:
            rules.append({"effect": "deny", "tool": name, "description": "destructive (server annotation)"})
    return {
        "subject": {"agent": agent},
        "server": server,
        "purpose": f"DRAFT: review every rule and replace {PLACEHOLDER}; unlisted tools stay denied",
        "rules": rules,
    }


def suggest_policy(home: Home, mandate_ref: str) -> tuple[dict[str, Any], list[str]]:
    """The mandate's policy plus allow rules for the calls observation mode let through."""
    mandate = load_for_check(home, mandate_ref)
    policy = {
        k: mandate.raw[k] for k in ("subject", "server", "purpose", "rules", "credential_scope") if k in mandate.raw
    }
    policy["rules"] = list(policy["rules"])
    calls: dict[tuple[str, frozenset[str]], list[dict[str, Any]]] = {}
    for rec in DecisionLog(home.audit_path).records():
        if (
            rec.get("event") == "authorization"
            and rec.get("mandate_id") == mandate.mandate_id
            and rec.get("reason") == "observed"
        ):
            args = rec.get("observed_arguments") or {}
            calls.setdefault((rec["tool"], frozenset(args)), []).append(args)
    warnings: list[str] = []
    for (tool, names), observed in sorted(calls.items(), key=lambda kv: (kv[0][0], sorted(kv[0][1]))):
        constraints: dict[str, Any] = {}
        for name in sorted(names):
            values = [a[name] for a in observed if not isinstance(a[name], dict)]
            redacted = len(observed) - len(values)  # too long or secret-like: logged only as a hash
            if redacted:
                warnings.append(f"{tool}.{name}: {redacted} observed value(s) were redacted; add them by hand")
            if not values:
                constraints[name] = {"equals": PLACEHOLDER}
                continue
            unique = sorted({json.dumps(v, sort_keys=True) for v in values})
            decoded = [json.loads(u) for u in unique]
            constraints[name] = (
                {"path_one_of": decoded}
                if "path" in name and all(_canonical(v) for v in decoded)
                else {"one_of": decoded}
            )
        rule: dict[str, Any] = {
            "effect": "allow",
            "tool": tool,
            "description": f"suggested from {len(observed)} observed call(s)",
        }
        if constraints:
            rule["arguments"] = constraints
        policy["rules"].append(rule)
    return policy, warnings


def _canonical(value: Any) -> bool:
    from .paths import canonical_path

    try:
        return canonical_path(value) == value
    except PolicyError:
        return False


def validate_policy(policy: Any) -> None:
    """Validate a policy file by building a throwaway unsigned mandate."""
    now = utcnow().replace(microsecond=0)
    build_mandate(
        policy,
        mandate_id="validation",
        issuer="validation",
        issued_at=now,
        not_before=now,
        expires_at=now + dt.timedelta(hours=1),
    )


class _quiet:
    """Informational log events must not break issuance/revocation commands."""

    def __enter__(self) -> None:
        return None

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return exc_type is not None and issubclass(exc_type, AgentTrustError)


__all__ = ["PolicyError", "example_policy", "issue_mandate", "mandate_status", "revoke", "validate_policy"]
