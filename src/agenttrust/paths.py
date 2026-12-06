"""Resource identifier canonicalization for path-like tool arguments.

Allow rules compare the *strict* canonical form: anything ambiguous
(absolute paths, ``..``, backslashes, control characters, non-NFC Unicode,
home or drive prefixes) is rejected and therefore denied.

Deny rules compare a *loose* form (case-folded, NFC) so that a deny on
``secrets.env`` also catches ``SECRETS.ENV`` on case-insensitive file systems.
Matching is widened for denies and narrowed for allows.

AgentTrust cannot see the downstream server's file system, so it cannot
resolve symlinks. The downstream server must still confine itself; see
docs/THREAT_MODEL.md.
"""

from __future__ import annotations

import re
import unicodedata

from .errors import PolicyError

MAX_PATH_LENGTH = 1024
_DRIVE = re.compile(r"^[A-Za-z]:")


def canonical_path(value: object) -> str:
    """Return the canonical relative POSIX form of ``value`` or raise PolicyError."""
    if not isinstance(value, str):
        raise PolicyError("path must be a string")
    if not value or len(value) > MAX_PATH_LENGTH:
        raise PolicyError("path must be 1 to 1024 characters")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise PolicyError("path contains control characters")
    if "\\" in value:
        raise PolicyError("backslashes are not accepted in paths")
    if unicodedata.normalize("NFC", value) != value:
        raise PolicyError("path is not in Unicode NFC form")
    if value.startswith("/") or value.startswith("~") or _DRIVE.match(value):
        raise PolicyError("absolute, home-relative and drive paths are not accepted")
    parts = [p for p in value.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise PolicyError("'..' path segments are not accepted")
    # Re-check after normalization: "./~" or "./C:x" would otherwise canonicalize to a home or drive path
    # that is itself rejected (found by tests/test_properties.py).
    if parts and (parts[0].startswith("~") or _DRIVE.match(parts[0])):
        raise PolicyError("absolute, home-relative and drive paths are not accepted")
    if any(len(p) > 255 for p in parts):
        raise PolicyError("path segment longer than 255 characters")
    return "/".join(parts) if parts else "."


def loose_path(value: object) -> str:
    """Case-folded, NFC canonical form used only for deny matching."""
    canon = canonical_path(unicodedata.normalize("NFC", value) if isinstance(value, str) else value)
    return unicodedata.normalize("NFC", canon.casefold())


def is_under(path: str, prefix: str) -> bool:
    """Component-wise containment: ``src/a`` is under ``src``; ``srcx`` is not."""
    if prefix == ".":
        return True
    if path == ".":
        return False
    p_parts, pre_parts = path.split("/"), prefix.split("/")
    return p_parts[: len(pre_parts)] == pre_parts
