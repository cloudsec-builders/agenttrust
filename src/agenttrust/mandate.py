"""Mandate (version 2) model and strict validation.

A mandate is a signed, time-boxed grant from an issuing principal to one
agent identity, for one downstream MCP server, listing exactly which tools
may be called and with which argument values.

Validation is strict and fail-closed: unknown fields, floats, wildcards,
non-canonical paths and over-long validity windows are rejected rather than
interpreted.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import json
import re
from typing import Any

from .canonical import canonical_dumps, sha256_hex
from .errors import PolicyError
from .paths import canonical_path
from .timeutil import format_time, parse_time

MANDATE_VERSION = 2
MAX_VALIDITY = dt.timedelta(days=30)
MAX_RULES = 256
MAX_ONE_OF = 256

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
_TOOL = re.compile(r"^[A-Za-z0-9_./-]{1,128}$")
_ARG = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")

TOP_LEVEL_KEYS = {
    "version",
    "mandate_id",
    "issuer",
    "subject",
    "purpose",
    "server",
    "issued_at",
    "not_before",
    "expires_at",
    "rules",
    "audience",
    "tool_digests",
    "credential_scope",
    "signature",
}
# audience (optional): the broker instance a mandate is valid on; brokers require it.
# tool_digests (optional): {tool: "sha256:<hex>"} of each granted tool's definition at issuance.
# credential_scope (optional): narrows the short-lived credential minted for the session.
REQUIRED_KEYS = TOP_LEVEL_KEYS - {"signature", "audience", "tool_digests", "credential_scope"}
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
SUBJECT_KEYS = {"agent", "session"}
RULE_KEYS = {"effect", "tool", "arguments", "additional_arguments", "description"}

VALUE_OPS = {"equals", "one_of"}
PATH_OPS = {"path_equals", "path_one_of", "path_under"}
CONSTRAINT_OPS = VALUE_OPS | PATH_OPS | {"any"}


def tool_digest(tool: dict[str, Any]) -> str:
    """Fingerprint of a tool definition exactly as the server lists it (for tool_digests)."""
    return "sha256:" + sha256_hex(tool)


@dataclasses.dataclass(frozen=True)
class Constraint:
    op: str
    value: Any


@dataclasses.dataclass(frozen=True)
class Rule:
    index: int
    effect: str
    tool: str
    arguments: dict[str, Constraint]
    additional_arguments: str
    description: str | None

    @property
    def unconditional(self) -> bool:
        return not self.arguments


@dataclasses.dataclass(frozen=True)
class Mandate:
    mandate_id: str
    issuer: str
    agent: str
    session: str | None
    purpose: str
    server: str
    issued_at: dt.datetime
    not_before: dt.datetime
    expires_at: dt.datetime
    rules: tuple[Rule, ...]
    signature: dict[str, Any] | None
    raw: dict[str, Any] = dataclasses.field(repr=False, compare=False)
    audience: str | None = None
    tool_digests: dict[str, str] | None = None

    def allowed_tools(self) -> set[str]:
        """Tools with at least one allow rule and no unconditional deny."""
        denied = {r.tool for r in self.rules if r.effect == "deny" and r.unconditional}
        return {r.tool for r in self.rules if r.effect == "allow"} - denied

    def rules_for(self, tool: str) -> list[Rule]:
        return [r for r in self.rules if r.tool == tool]

    def unsigned_payload(self) -> dict[str, Any]:
        return {k: v for k, v in self.raw.items() if k != "signature"}


def _require_str(
    obj: dict[str, Any], key: str, *, pattern: re.Pattern[str] | None = None, max_len: int = 256, where: str = "mandate"
) -> str:
    value = obj.get(key)
    if not isinstance(value, str) or not value.strip():
        raise PolicyError(f"{where}.{key} must be a non-empty string")
    if len(value) > max_len:
        raise PolicyError(f"{where}.{key} is longer than {max_len} characters")
    if pattern is not None and not pattern.match(value):
        raise PolicyError(f"{where}.{key} contains unsupported characters: {value!r}")
    return value


def _reject_floats(value: Any, where: str) -> None:
    if isinstance(value, float):
        raise PolicyError(f"floating point values are not allowed in mandates ({where})")
    if isinstance(value, dict):
        for k, v in value.items():
            _reject_floats(v, f"{where}.{k}")
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _reject_floats(v, f"{where}[{i}]")


def _parse_constraint(raw: Any, where: str) -> Constraint:
    if not isinstance(raw, dict) or len(raw) != 1:
        raise PolicyError(f"{where} must be an object with exactly one operator: {sorted(CONSTRAINT_OPS)}")
    ((op, value),) = raw.items()
    if op not in CONSTRAINT_OPS:
        raise PolicyError(f"{where}: unknown operator {op!r}; supported: {sorted(CONSTRAINT_OPS)}")
    if op == "any":
        if value is not True:
            raise PolicyError(f"{where}: 'any' must be true")
        return Constraint(op, True)
    if op == "equals":
        if isinstance(value, str) and "*" in value:
            raise PolicyError(f"{where}: wildcards are not supported; '*' would be matched literally")
        return Constraint(op, value)
    if op == "one_of":
        if not isinstance(value, list) or not value or len(value) > MAX_ONE_OF:
            raise PolicyError(f"{where}: one_of must be a non-empty list of at most {MAX_ONE_OF} values")
        return Constraint(op, tuple(value))
    # Path operators: values must already be in canonical form, so the policy
    # author sees exactly what will be compared.
    values = value if op == "path_one_of" else [value]
    if op == "path_one_of" and (not isinstance(value, list) or not value or len(value) > MAX_ONE_OF):
        raise PolicyError(f"{where}: path_one_of must be a non-empty list of at most {MAX_ONE_OF} paths")
    for item in values:
        canon = canonical_path(item)
        if canon != item:
            raise PolicyError(f"{where}: path {item!r} is not canonical; write it as {canon!r}")
    return Constraint(op, tuple(values) if op == "path_one_of" else value)


def _parse_rule(raw: Any, index: int) -> Rule:
    where = f"rules[{index}]"
    if not isinstance(raw, dict):
        raise PolicyError(f"{where} must be an object")
    unknown = set(raw) - RULE_KEYS
    if unknown:
        raise PolicyError(f"{where}: unknown fields {sorted(unknown)}")
    effect = raw.get("effect")
    if effect not in ("allow", "deny"):
        raise PolicyError(f"{where}.effect must be 'allow' or 'deny'")
    tool = _require_str(raw, "tool", pattern=_TOOL, max_len=128, where=where)
    args_raw = raw.get("arguments", {})
    if not isinstance(args_raw, dict):
        raise PolicyError(f"{where}.arguments must be an object")
    arguments: dict[str, Constraint] = {}
    for name, constraint in args_raw.items():
        if not _ARG.match(name):
            raise PolicyError(f"{where}.arguments: unsupported argument name {name!r}")
        arguments[name] = _parse_constraint(constraint, f"{where}.arguments.{name}")
    additional = raw.get("additional_arguments", "deny")
    if "additional_arguments" in raw and effect == "deny":
        raise PolicyError(f"{where}: additional_arguments only applies to allow rules")
    if additional not in ("deny", "allow"):
        raise PolicyError(f"{where}.additional_arguments must be 'deny' or 'allow'")
    description = raw.get("description")
    if description is not None and (not isinstance(description, str) or len(description) > 500):
        raise PolicyError(f"{where}.description must be a string of at most 500 characters")
    return Rule(index, effect, tool, arguments, additional, description)


def parse_mandate(raw: Any) -> Mandate:
    """Validate a decoded mandate document and return the typed model.

    Signature verification is *not* performed here; see :mod:`agenttrust.signing`.
    """
    if not isinstance(raw, dict):
        raise PolicyError("mandate must be a JSON object")
    if raw.get("version") != MANDATE_VERSION:
        raise PolicyError(f"unsupported mandate version {raw.get('version')!r}; expected {MANDATE_VERSION}")
    unknown = set(raw) - TOP_LEVEL_KEYS
    if unknown:
        raise PolicyError(f"unknown mandate fields {sorted(unknown)}")
    missing = REQUIRED_KEYS - set(raw)
    if missing:
        raise PolicyError(f"missing mandate fields {sorted(missing)}")
    _reject_floats({k: v for k, v in raw.items() if k != "signature"}, "mandate")

    mandate_id = _require_str(raw, "mandate_id", pattern=_ID, max_len=128)
    issuer = _require_str(raw, "issuer", max_len=256)
    purpose = _require_str(raw, "purpose", max_len=500)
    server = _require_str(raw, "server", pattern=_ID, max_len=128)

    subject = raw["subject"]
    if not isinstance(subject, dict) or set(subject) - SUBJECT_KEYS:
        raise PolicyError("mandate.subject must be an object with 'agent' and optional 'session'")
    agent = _require_str(subject, "agent", pattern=_ID, max_len=128, where="subject")
    session = None
    if "session" in subject:
        session = _require_str(subject, "session", pattern=_ID, max_len=128, where="subject")

    issued_at = parse_time(raw["issued_at"], "issued_at")
    not_before = parse_time(raw["not_before"], "not_before")
    expires_at = parse_time(raw["expires_at"], "expires_at")
    if not_before >= expires_at:
        raise PolicyError("not_before must be earlier than expires_at")
    if expires_at - not_before > MAX_VALIDITY:
        raise PolicyError("mandate validity window exceeds 30 days")

    rules_raw = raw["rules"]
    if not isinstance(rules_raw, list) or not rules_raw:
        raise PolicyError("rules must be a non-empty list")
    if len(rules_raw) > MAX_RULES:
        raise PolicyError(f"at most {MAX_RULES} rules are supported")
    rules = tuple(_parse_rule(r, i) for i, r in enumerate(rules_raw))
    if not any(r.effect == "allow" for r in rules):
        raise PolicyError("mandate grants nothing: add at least one allow rule")

    signature = raw.get("signature")
    if signature is not None and not isinstance(signature, dict):
        raise PolicyError("signature must be an object")
    audience = _require_str(raw, "audience", pattern=_ID, max_len=128) if "audience" in raw else None
    if "credential_scope" in raw:
        from .credentials import validate_scope

        validate_scope(raw["credential_scope"])
    tool_digests = raw.get("tool_digests")
    if tool_digests is not None:
        granted = {r.tool for r in rules if r.effect == "allow"}
        if (
            not isinstance(tool_digests, dict)
            or set(tool_digests) != granted
            or not all(isinstance(v, str) and _DIGEST.match(v) for v in tool_digests.values())
        ):
            raise PolicyError("tool_digests must map every allowed tool to 'sha256:<64 hex>'")

    return Mandate(
        mandate_id=mandate_id,
        issuer=issuer,
        agent=agent,
        session=session,
        purpose=purpose,
        server=server,
        issued_at=issued_at,
        not_before=not_before,
        expires_at=expires_at,
        rules=rules,
        signature=signature,
        raw=raw,
        audience=audience,
        tool_digests=tool_digests,
    )


def build_mandate(
    policy: dict[str, Any],
    *,
    mandate_id: str,
    issuer: str,
    issued_at: dt.datetime,
    not_before: dt.datetime,
    expires_at: dt.datetime,
    audience: str | None = None,
    tool_digests: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Turn a policy file (subject, server, purpose, rules) into an unsigned mandate.

    The issuer and validity window come from the trusted issuing side, never
    from the policy file.
    """
    if not isinstance(policy, dict):
        raise PolicyError("policy must be a JSON/TOML object")
    allowed = {"subject", "server", "purpose", "rules", "credential_scope"}
    unknown = set(policy) - allowed
    if unknown:
        raise PolicyError(f"unknown policy fields {sorted(unknown)}; expected {sorted(allowed)}")
    doc = {
        "version": MANDATE_VERSION,
        "mandate_id": mandate_id,
        "issuer": issuer,
        "subject": policy.get("subject"),
        "server": policy.get("server"),
        "purpose": policy.get("purpose"),
        "issued_at": format_time(issued_at),
        "not_before": format_time(not_before),
        "expires_at": format_time(expires_at),
        "rules": policy.get("rules"),
    }
    if "credential_scope" in policy:
        doc["credential_scope"] = policy["credential_scope"]
    if audience is not None:
        doc["audience"] = audience
    if tool_digests is not None:
        doc["tool_digests"] = tool_digests
    parse_mandate(doc)  # validate before anything is signed
    # Round-trip through canonical JSON so only plain JSON types remain.
    return json.loads(canonical_dumps(doc))
