"""Authorization decision service.

:class:`Authorizer` is the single place where a tool-call decision is made.
It combines the verified mandate, the trusted identity context supplied by
the operator (never by the agent), the revocation state, the clock and the
decision log. Every failure path returns *deny*.

The :class:`AuthorizationBackend` protocol is the seam for a future managed
service: a remote backend can implement the same interface (central
mandates, fleet-wide revocation, central audit) without changing the proxy.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import pathlib
from collections.abc import Callable
from typing import Any, Protocol

from .audit import DecisionLog, redact_value
from .canonical import sha256_hex, strict_loads
from .config import Home
from .errors import AgentTrustError, AuditError, ConfigError, PolicyError, RevocationError, SignatureError
from .mandate import Mandate, parse_mandate, tool_digest
from .policy import Decision, deny, describe_constraints, evaluate
from .revocation import RevocationStore
from .signing import load_trusted_keys, verify_mandate
from .timeutil import utcnow

MAX_MANDATE_FILE = 1024 * 1024


@dataclasses.dataclass(frozen=True)
class TrustedContext:
    """Identity context established by the operator's configuration.

    ``agent`` and ``server`` come from the ``agenttrust serve`` command line
    written by the developer, not from any MCP message. ``client_claimed`` is
    whatever the MCP client said about itself; it is logged, never trusted.
    """

    agent: str
    server: str
    session: str | None = None
    client_claimed: dict[str, Any] | None = None


class AuthorizationBackend(Protocol):
    """What the proxy needs from an authorization service.

    A tool call goes through three recorded steps, correlated by ``call_id``:

    1. ``authorize_tool_call``: the policy decision;
    2. ``confirm_forward``: revocation and expiry re-checked immediately
       before the request is written to the downstream server; a deny here
       means the call is not forwarded;
    3. ``record_outcome``: what the downstream server reported, if anything.

    An ``allow`` decision is therefore *not* evidence that anything ran.
    """

    def visible_tools(self) -> set[str]: ...

    def tool_visible(self, name: str) -> bool: ...

    def definition_ok(self, tool: dict[str, Any]) -> bool: ...

    def definitions_changed(self) -> None: ...

    def describe_tool(self, tool: str) -> str: ...

    def authorize_tool_call(self, tool: str, arguments: Any, *, call_id: str | None = None) -> Decision: ...

    def confirm_forward(self, call_id: str, tool: str) -> Decision: ...

    def record_outcome(self, call_id: str, tool: str, outcome: str, **fields: Any) -> None: ...

    def record_event(self, event: dict[str, Any]) -> None: ...


# Only "not planned" denials can be observed; explicit denies, bad paths, expiry etc. always deny.
OBSERVABLE = {"tool_not_permitted", "argument_not_permitted"}

# Outcomes recorded for a forwarded call (see docs/THREAT_MODEL.md, AT-10).
OUTCOMES = {
    "completed",  # downstream returned a result without isError (its claim, not verified)
    "tool_error",  # downstream returned a result with isError: true
    "protocol_error",  # downstream returned a JSON-RPC error
    "input_required_rejected",  # downstream asked for more input; not supported in 0.2.x
    "task_rejected",  # downstream turned the call into a task; may still run downstream
    "invalid_result",  # downstream result was malformed
    "cancel_requested",  # client sent notifications/cancelled; not a final outcome
    "unknown",  # no response (downstream exited or proxy stopped); may or may not have run
}

_GENERIC_STATE_ERROR = (
    "AgentTrust could not verify its authorization state, so the call was not executed. "
    "The operator can run 'agenttrust doctor'."
)
_AGENT_MESSAGES = {
    "explicit_deny": "a deny rule in the mandate matches this call",
    "argument_not_permitted": "this tool is permitted only with the argument values shown in its description",
    "tool_not_permitted": "this tool is not granted by the current mandate",
    "invalid_path": "a path argument is not an acceptable workspace-relative path",
    "expired": "the mandate has expired",
    "not_yet_valid": "the mandate is not valid yet",
    "revoked": "the mandate has been revoked",
    "agent_mismatch": "the mandate does not cover this agent",
    "session_mismatch": "the mandate does not cover this session",
    "server_mismatch": "the mandate does not cover this server",
    "invalid_arguments": "the tool arguments are malformed",
    "invalid_request": "the request is malformed",
    "tool_definition_unverified": "this tool's current definition does not match the one the mandate was issued for",
    "revocation_state_unavailable": _GENERIC_STATE_ERROR,
    "audit_unavailable": _GENERIC_STATE_ERROR,
    "evaluation_error": _GENERIC_STATE_ERROR,
}


def agent_message(decision: Decision, rule_description: str | None = None) -> str:
    """Text shown to the agent for a denial.

    Data minimization: only fixed templates, plus the rule description the
    mandate author wrote for an explicit deny. Internal details (file paths,
    parser errors, mandate ids) stay in the local decision log.
    """
    text = _AGENT_MESSAGES.get(decision.reason, "the call is not authorized")
    if decision.reason == "explicit_deny" and rule_description:
        text = f"{text} ({rule_description.rstrip('.')})"
    return (
        f"AgentTrust denied this tool call ({decision.reason}): {text}. "
        "This decision is enforced outside the model and cannot be overridden from the conversation."
    )


def load_verified_mandate(
    path: pathlib.Path,
    trusted_keys_dir: pathlib.Path,
    *,
    audience: str | None = None,
    require_scope: bool = False,
) -> Mandate:
    """Read, signature-check and validate a v2 mandate file.

    Issuer scopes in the home (issuers.json) are always enforced when present;
    ``require_scope`` (broker mode) also rejects keys without a scope.
    ``audience``: if given, the mandate must carry exactly this audience.
    """
    from .issuers import check_scope, load_scopes

    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read mandate {path}: {exc}") from exc
    if len(raw_bytes) > MAX_MANDATE_FILE:
        raise PolicyError("mandate file is too large")
    raw = strict_loads(raw_bytes)
    mandate = parse_mandate(raw)
    key_id = verify_mandate(raw, load_trusted_keys(trusted_keys_dir))
    check_scope(mandate, key_id, load_scopes(trusted_keys_dir.parent), required=require_scope)
    if audience is not None and mandate.audience != audience:
        raise SignatureError(f"mandate audience {mandate.audience!r} is not this broker ({audience})")
    return mandate


def find_current_mandate(
    home: Home, agent: str, server: str, now: dt.datetime | None = None, *, broker: bool = False
) -> pathlib.Path:
    """Newest valid, signed, unrevoked mandate for (agent, server) in the home.

    ``broker``: only mandates bound to this home's instance id and signed by a scoped issuer.
    """
    now = now or utcnow()
    store = RevocationStore(home.revocations_path)
    best: tuple[dt.datetime, pathlib.Path] | None = None
    for path in home.iter_mandate_files():
        try:
            m = load_verified_mandate(
                path, home.trusted_keys_dir, audience=home.instance_id() if broker else None, require_scope=broker
            )
        except AgentTrustError:
            continue
        if m.agent != agent or m.server != server or not (m.not_before <= now < m.expires_at):
            continue
        if store.is_revoked(m.mandate_id, m.issued_at):
            continue
        if best is None or m.issued_at > best[0]:
            best = (m.issued_at, path)
    if best is None:
        raise ConfigError(
            f"no active mandate for agent {agent!r} on server {server!r}; issue one with 'agenttrust mandate issue'"
        )
    return best[1]


class Authorizer:
    """Local, fail-closed implementation of :class:`AuthorizationBackend`."""

    def __init__(
        self,
        mandate: Mandate,
        context: TrustedContext,
        revocations: RevocationStore,
        log: DecisionLog,
        clock: Callable[[], dt.datetime] = utcnow,
    ):
        self.mandate = mandate
        self.context = context
        self.revocations = revocations
        self.log = log
        self.clock = clock
        # Observation mode (serve --observe): until this time, calls denied only because the
        # mandate does not plan them are let through and logged as would_deny.
        self.observe_until: dt.datetime | None = None
        # Pinned tools whose definition this session's tools/list showed unchanged.
        self._verified_tools: set[str] = set()

    @classmethod
    def from_home(cls, home: Home, mandate_path: pathlib.Path, context: TrustedContext) -> Authorizer:
        mandate = load_verified_mandate(mandate_path, home.trusted_keys_dir)
        return cls(mandate, context, RevocationStore(home.revocations_path), DecisionLog(home.audit_path))

    def visible_tools(self) -> set[str]:
        return self.mandate.allowed_tools()

    def _observing(self) -> bool:
        return self.observe_until is not None and self.clock() < self.observe_until

    def tool_visible(self, name: str) -> bool:
        if name in self.mandate.allowed_tools():
            return True
        hard_denied = {r.tool for r in self.mandate.rules if r.effect == "deny" and r.unconditional}
        return self._observing() and name not in hard_denied

    def describe_tool(self, tool: str) -> str:
        return describe_constraints(self.mandate, tool)

    def _constrained_values(self, tool: str, arguments: Any) -> dict[str, Any]:
        if not isinstance(arguments, dict):
            return {}
        names = {n for r in self.mandate.rules_for(tool) for n, c in r.arguments.items() if c.op != "any"}
        return {n: redact_value(arguments[n]) for n in sorted(names) if n in arguments}

    def definition_ok(self, tool: dict[str, Any]) -> bool:
        """True unless the mandate pins this tool to a different definition."""
        pins, name = self.mandate.tool_digests, tool.get("name")
        if pins is None:
            return True
        ok = isinstance(name, str) and pins.get(name) == tool_digest(tool)
        if ok:
            self._verified_tools.add(name)
        else:
            self._verified_tools.discard(name)
        return ok

    def definitions_changed(self) -> None:
        self._verified_tools.clear()

    def _is_revoked(self) -> bool:
        return self.revocations.is_revoked(self.mandate.mandate_id, self.mandate.issued_at)

    def rule_description(self, decision: Decision) -> str | None:
        if decision.rule_index is None:
            return None
        return self.mandate.rules[decision.rule_index].description

    def authorize_tool_call(self, tool: str, arguments: Any, *, call_id: str | None = None) -> Decision:
        try:
            revoked = self._is_revoked()
            decision = evaluate(
                self.mandate,
                agent=self.context.agent,
                server=self.context.server,
                tool=tool,
                arguments=arguments,
                now=self.clock(),
                revoked=revoked,
                session=self.context.session,
            )
            pins = self.mandate.tool_digests
            if decision.allowed and pins is not None and tool not in self._verified_tools:
                decision = deny("tool_definition_unverified", "list tools first; the definition must match the pin")
        except RevocationError as exc:
            decision = deny("revocation_state_unavailable", str(exc))
        except Exception as exc:  # noqa: BLE001 - any evaluation failure must deny
            decision = deny("evaluation_error", type(exc).__name__)

        observed = None
        if not decision.allowed and decision.reason in OBSERVABLE and self._observing():
            observed = decision.reason
            decision = Decision("allow", "observed", None, f"would be denied ({observed})")
        event = {
            "event": "authorization",
            "call_id": call_id,
            "tool": tool[:256] if isinstance(tool, str) else repr(tool)[:128],
            "argument_names": sorted(str(k)[:128] for k in arguments)[:64] if isinstance(arguments, dict) else None,
            "arguments_sha256": _safe_digest(arguments),
            "constrained_values": self._constrained_values(tool, arguments),
            **decision.as_dict(),
        }
        if observed:
            # Observation is an explicit developer mode: values (redacted when secret-like) are kept so
            # `policy suggest` can propose rules.
            event["would_deny"] = observed
            event["observed_arguments"] = (
                {str(k)[:128]: redact_value(v) for k, v in arguments.items()} if isinstance(arguments, dict) else {}
            )
        try:
            self.record_event(event)
        except AuditError as exc:
            if decision.allowed:
                # An action we cannot record is an action we do not allow.
                return deny("audit_unavailable", str(exc))
        return decision

    def confirm_forward(self, call_id: str, tool: str) -> Decision:
        """Last check before the request is written downstream.

        Re-reads revocation state and the clock, then records the forwarding
        attempt. Any failure, including failure to record, aborts forwarding.
        """
        try:
            now = self.clock()
            if self._is_revoked():
                decision = deny("revoked", "revoked between authorization and forwarding")
            elif now >= self.mandate.expires_at:
                decision = deny("expired", "expired between authorization and forwarding")
            else:
                decision = Decision("allow", "forwarded")
        except RevocationError as exc:
            decision = deny("revocation_state_unavailable", str(exc))
        except Exception as exc:  # noqa: BLE001
            decision = deny("evaluation_error", type(exc).__name__)
        status = "forwarded" if decision.allowed else "aborted"
        try:
            self.record_event(
                {
                    "event": "forward",
                    "call_id": call_id,
                    "tool": tool[:256],
                    "status": status,
                    **({} if decision.allowed else {"reason": decision.reason, "detail": decision.detail}),
                }
            )
        except AuditError as exc:
            return deny("audit_unavailable", str(exc))
        return decision

    def record_outcome(self, call_id: str, tool: str, outcome: str, **fields: Any) -> None:
        """Record what the downstream server reported. Never raises AuditError."""
        if outcome not in OUTCOMES:
            outcome = "unknown"
        try:
            revoked_now: bool | None = self._is_revoked()
        except RevocationError:
            revoked_now = None
        event = {
            "event": "outcome",
            "call_id": call_id,
            "tool": tool[:256],
            "outcome": outcome,
            "mandate_revoked_at_outcome": revoked_now,
        }
        event.update({k: v for k, v in fields.items() if k in ("error_code", "result_bytes", "result_type")})
        try:
            self.record_event(event)
        except AuditError:
            pass  # the call already ran (or not); nothing left to deny

    def record_event(self, event: dict[str, Any]) -> None:
        payload = {
            "mandate_id": self.mandate.mandate_id,
            "agent": self.context.agent,
            "server": self.context.server,
            **event,
        }
        self.log.append(payload)


def _safe_digest(arguments: Any) -> str | None:
    try:
        return sha256_hex(arguments)
    except (TypeError, ValueError):
        return None


__all__ = [
    "AuthorizationBackend",
    "Authorizer",
    "SignatureError",
    "TrustedContext",
    "find_current_mandate",
    "load_verified_mandate",
]
