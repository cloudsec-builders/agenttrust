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
from .mandate import Mandate, parse_mandate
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
    def visible_tools(self) -> set[str]: ...

    def describe_tool(self, tool: str) -> str: ...

    def authorize_tool_call(self, tool: str, arguments: Any) -> Decision: ...

    def record_event(self, event: dict[str, Any]) -> None: ...


def load_verified_mandate(path: pathlib.Path, trusted_keys_dir: pathlib.Path) -> Mandate:
    """Read, signature-check and validate a v2 mandate file."""
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read mandate {path}: {exc}") from exc
    if len(raw_bytes) > MAX_MANDATE_FILE:
        raise PolicyError("mandate file is too large")
    raw = strict_loads(raw_bytes)
    mandate = parse_mandate(raw)
    verify_mandate(raw, load_trusted_keys(trusted_keys_dir))
    return mandate


def find_current_mandate(home: Home, agent: str, server: str, now: dt.datetime | None = None) -> pathlib.Path:
    """Newest valid, signed, unrevoked mandate for (agent, server) in the home."""
    now = now or utcnow()
    store = RevocationStore(home.revocations_path)
    best: tuple[dt.datetime, pathlib.Path] | None = None
    for path in home.iter_mandate_files():
        try:
            m = load_verified_mandate(path, home.trusted_keys_dir)
        except AgentTrustError:
            continue
        if m.agent != agent or m.server != server or not (m.not_before <= now < m.expires_at):
            continue
        if store.is_revoked(m.mandate_id):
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

    @classmethod
    def from_home(cls, home: Home, mandate_path: pathlib.Path, context: TrustedContext) -> Authorizer:
        mandate = load_verified_mandate(mandate_path, home.trusted_keys_dir)
        return cls(mandate, context, RevocationStore(home.revocations_path), DecisionLog(home.audit_path))

    def visible_tools(self) -> set[str]:
        return self.mandate.allowed_tools()

    def describe_tool(self, tool: str) -> str:
        return describe_constraints(self.mandate, tool)

    def _constrained_values(self, tool: str, arguments: Any) -> dict[str, Any]:
        if not isinstance(arguments, dict):
            return {}
        names = {n for r in self.mandate.rules_for(tool) for n, c in r.arguments.items() if c.op != "any"}
        return {n: redact_value(arguments[n]) for n in sorted(names) if n in arguments}

    def authorize_tool_call(self, tool: str, arguments: Any) -> Decision:
        try:
            revoked = self.revocations.is_revoked(self.mandate.mandate_id)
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
        except RevocationError as exc:
            decision = deny("revocation_state_unavailable", str(exc))
        except Exception as exc:  # noqa: BLE001 - any evaluation failure must deny
            decision = deny("evaluation_error", type(exc).__name__)

        event = {
            "event": "tool_call",
            "mandate_id": self.mandate.mandate_id,
            "agent": self.context.agent,
            "server": self.context.server,
            "tool": tool[:256] if isinstance(tool, str) else repr(tool)[:128],
            "argument_names": sorted(str(k)[:128] for k in arguments)[:64] if isinstance(arguments, dict) else None,
            "arguments_sha256": _safe_digest(arguments),
            "constrained_values": self._constrained_values(tool, arguments),
            **decision.as_dict(),
        }
        try:
            self.log.append(event)
        except AuditError as exc:
            if decision.allowed:
                # An action we cannot record is an action we do not allow.
                return deny("audit_unavailable", str(exc))
        return decision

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
