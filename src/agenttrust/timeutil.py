"""Time parsing helpers. All timestamps are timezone-aware UTC."""

from __future__ import annotations

import datetime as dt
import re

from .errors import PolicyError

UTC = dt.UTC

_RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})$")
_DURATION = re.compile(r"^(\d+)([smhd])$")
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
MAX_TTL = dt.timedelta(days=30)


def utcnow() -> dt.datetime:
    return dt.datetime.now(UTC)


def parse_time(value: object, field: str = "timestamp") -> dt.datetime:
    """Parse a strict RFC 3339 timestamp that includes a timezone."""
    if not isinstance(value, str) or not _RFC3339.match(value):
        raise PolicyError(f"{field} must be an RFC 3339 timestamp with timezone, e.g. 2030-01-01T00:00:00Z")
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise PolicyError(f"invalid {field}") from exc
    return parsed.astimezone(UTC)


def format_time(value: dt.datetime) -> str:
    if value.tzinfo is None:
        raise PolicyError("timestamps must be timezone-aware")
    return value.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_duration(value: str) -> dt.timedelta:
    """Parse ``90s``, ``15m``, ``2h`` or ``1d``. Capped at 30 days."""
    match = _DURATION.match(value.strip()) if isinstance(value, str) else None
    if not match:
        raise PolicyError("duration must look like 90s, 15m, 2h or 1d")
    delta = dt.timedelta(seconds=int(match.group(1)) * _UNITS[match.group(2)])
    if delta <= dt.timedelta(0):
        raise PolicyError("duration must be positive")
    if delta > MAX_TTL:
        raise PolicyError("duration exceeds the 30 day maximum; short-lived mandates are safer")
    return delta
