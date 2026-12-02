"""Strict JSON parsing and canonical serialization.

AgentTrust evaluates and forwards the *same* parsed object, so a request is
never re-interpreted differently downstream. Parsing is deliberately strict:

* duplicate object keys are rejected (different parsers keep the first or the
  last value, which is a classic policy-bypass vector);
* ``NaN``/``Infinity`` literals are rejected;
* the caller enforces a size limit before parsing.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .errors import PolicyError


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise PolicyError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise PolicyError(f"non-standard JSON constant: {name}")


def strict_loads(text: str | bytes) -> Any:
    """Parse JSON, rejecting duplicate keys and non-finite numbers."""
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
        )
    except PolicyError:
        raise
    except (ValueError, TypeError, RecursionError) as exc:
        raise PolicyError(f"invalid JSON: {exc}") from exc


def canonical_dumps(value: Any) -> str:
    """Deterministic compact JSON used for hashing and signing.

    Keys are sorted and no insignificant whitespace is emitted. Mandates
    forbid floating point values, so number formatting is unambiguous for
    signed content.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha256_hex(value: Any) -> str:
    return hashlib.sha256(canonical_dumps(value).encode("utf-8")).hexdigest()
