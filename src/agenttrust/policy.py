"""Deterministic, fail-closed policy evaluation for one tool call.

Evaluation order (the first matching step decides):

1. revoked                       -> deny ``revoked``
2. before ``not_before``         -> deny ``not_yet_valid``
3. at or after ``expires_at``    -> deny ``expired``
4. agent identity mismatch       -> deny ``agent_mismatch``
   session binding mismatch      -> deny ``session_mismatch``
5. server binding mismatch       -> deny ``server_mismatch``
6. arguments not an object       -> deny ``invalid_arguments``
   path argument not canonical   -> deny ``invalid_path`` (absolute, ``..``, ...)
7. any matching deny rule        -> deny ``explicit_deny``
8. any matching allow rule       -> allow ``explicit_allow``
9. tool has allow rules          -> deny ``argument_not_permitted``
10. otherwise                    -> deny ``tool_not_permitted``

No LLM output, tool description or client-supplied identity takes part in
the decision.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import unicodedata
from typing import Any

from .canonical import canonical_dumps
from .errors import PolicyError
from .mandate import PATH_OPS, Constraint, Mandate, Rule
from .paths import canonical_path, is_under, loose_path

ALLOW = "allow"
DENY = "deny"


@dataclasses.dataclass(frozen=True)
class Decision:
    decision: str
    reason: str
    rule_index: int | None = None
    detail: str = ""

    @property
    def allowed(self) -> bool:
        return self.decision == ALLOW

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"decision": self.decision, "reason": self.reason}
        if self.rule_index is not None:
            out["rule_index"] = self.rule_index
        if self.detail:
            out["detail"] = self.detail
        return out


def deny(reason: str, detail: str = "", rule_index: int | None = None) -> Decision:
    return Decision(DENY, reason, rule_index, detail)


def _json_equal(a: Any, b: Any) -> bool:
    # Type-strict: 1 != true != "1".
    try:
        return canonical_dumps(a) == canonical_dumps(b)
    except (TypeError, ValueError):
        return False


def _loose_str(value: Any) -> Any:
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value).casefold()
    return value


def _allow_constraint_ok(c: Constraint, present: bool, value: Any) -> bool:
    """Strict matching: anything unexpected fails (= no allow)."""
    if c.op == "any":
        return True
    if not present:
        return False
    if c.op == "equals":
        return _json_equal(value, c.value)
    if c.op == "one_of":
        return any(_json_equal(value, v) for v in c.value)
    try:
        path = canonical_path(value)
    except PolicyError:
        return False
    if c.op == "path_equals":
        return path == c.value
    if c.op == "path_one_of":
        return path in c.value
    if c.op == "path_under":
        return is_under(path, c.value)
    return False


def _deny_constraint_hits(c: Constraint, present: bool, value: Any) -> bool:
    """Loose matching: anything unexpected counts as a hit (= deny)."""
    if c.op == "any" or not present:
        return True
    if c.op == "equals":
        return _json_equal(value, c.value) or _loose_str(value) == _loose_str(c.value)
    if c.op == "one_of":
        return any(_json_equal(value, v) or _loose_str(value) == _loose_str(v) for v in c.value)
    try:
        path = loose_path(value)
    except PolicyError:
        return True
    if c.op == "path_equals":
        return path == loose_path(c.value)
    if c.op == "path_one_of":
        return path in {loose_path(v) for v in c.value}
    if c.op == "path_under":
        return is_under(path, loose_path(c.value))
    return True


def _allow_rule_matches(rule: Rule, arguments: dict[str, Any]) -> bool:
    for name, constraint in rule.arguments.items():
        if not _allow_constraint_ok(constraint, name in arguments, arguments.get(name)):
            return False
    if rule.additional_arguments == "deny" and set(arguments) - set(rule.arguments):
        return False
    return True


def _deny_rule_matches(rule: Rule, arguments: dict[str, Any]) -> bool:
    return all(_deny_constraint_hits(c, name in arguments, arguments.get(name)) for name, c in rule.arguments.items())


def evaluate(
    mandate: Mandate,
    *,
    agent: str,
    server: str,
    tool: str,
    arguments: Any,
    now: dt.datetime,
    revoked: bool,
    session: str | None = None,
) -> Decision:
    """Evaluate one tool call. Never raises for request content; denies instead."""
    if now.tzinfo is None:
        return deny("evaluation_error", "clock is not timezone-aware")
    if revoked:
        return deny("revoked", f"mandate {mandate.mandate_id} has been revoked")
    if now < mandate.not_before:
        return deny("not_yet_valid", f"mandate is valid from {mandate.not_before.isoformat()}")
    if now >= mandate.expires_at:
        return deny("expired", f"mandate expired at {mandate.expires_at.isoformat()}")
    if agent != mandate.agent:
        return deny("agent_mismatch", "the configured agent identity is not the mandate subject")
    if mandate.session is not None and session != mandate.session:
        return deny("session_mismatch", "the mandate is bound to a different agent session")
    if server != mandate.server:
        return deny("server_mismatch", "the mandate is bound to a different downstream server")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return deny("invalid_arguments", "tool arguments must be a JSON object")
    if not isinstance(tool, str) or not tool:
        return deny("invalid_request", "tool name must be a non-empty string")

    rules = mandate.rules_for(tool)
    path_args = {n for r in rules for n, c in r.arguments.items() if c.op in PATH_OPS}
    for name in sorted(path_args):
        if name in arguments:
            try:
                canonical_path(arguments[name])
            except PolicyError as exc:
                return deny("invalid_path", f"argument {name!r} is not an acceptable workspace-relative path: {exc}")
    for rule in rules:
        if rule.effect == DENY and _deny_rule_matches(rule, arguments):
            return deny("explicit_deny", rule.description or f"rule {rule.index} denies {tool}", rule.index)
    for rule in rules:
        if rule.effect == ALLOW and _allow_rule_matches(rule, arguments):
            return Decision(ALLOW, "explicit_allow", rule.index, rule.description or "")
    if any(r.effect == ALLOW for r in rules):
        return deny(
            "argument_not_permitted", f"{tool} is permitted only with the argument values listed in the mandate"
        )
    return deny("tool_not_permitted", f"{tool} is not granted by mandate {mandate.mandate_id}")


def describe_constraints(mandate: Mandate, tool: str) -> str:
    """Short human/LLM-readable summary of what a tool may do (for tools/list)."""
    parts: list[str] = []
    for rule in mandate.rules_for(tool):
        if rule.effect != ALLOW:
            continue
        if not rule.arguments:
            parts.append("any arguments" if rule.additional_arguments == "allow" else "no arguments")
            continue
        items = []
        for name, c in rule.arguments.items():
            if c.op == "any":
                items.append(f"{name}=<any>")
            elif c.op in ("equals", "path_equals"):
                items.append(f"{name}={canonical_dumps(c.value)}")
            elif c.op in ("one_of", "path_one_of"):
                items.append(f"{name} in {canonical_dumps(list(c.value))}")
            elif c.op == "path_under":
                items.append(f"{name} under {canonical_dumps(c.value)}")
        parts.append(", ".join(items))
    return "; or ".join(parts)
