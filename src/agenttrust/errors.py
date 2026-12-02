"""Exception hierarchy.

Every error raised on an authorization path is converted into a *deny*
decision by the caller. No exception type in this module can grant access.
"""

from __future__ import annotations


class AgentTrustError(Exception):
    """Base class for AgentTrust errors."""


class PolicyError(AgentTrustError, ValueError):
    """Malformed mandate, policy file or authorization request."""


class SignatureError(AgentTrustError):
    """A mandate signature is missing, malformed, untrusted or invalid."""


class RevocationError(AgentTrustError):
    """The revocation state cannot be read or written."""


class AuditError(AgentTrustError):
    """The decision log cannot be written or fails verification."""


class ConfigError(AgentTrustError):
    """The local AgentTrust configuration is missing or invalid."""
