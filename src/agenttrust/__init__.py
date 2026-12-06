"""AgentTrust: signed, time-boxed, revocable permissions for AI agent tool calls.

The version 1 API (``decide``, ``validate``, ``parse_time``, ``append_audit``,
``PolicyError``) is re-exported for compatibility with 0.1.0.
"""

from .errors import PolicyError
from .legacy import append_audit, decide, parse_time, validate

__version__ = "0.3.0"

__all__ = ["PolicyError", "__version__", "append_audit", "decide", "parse_time", "validate"]
