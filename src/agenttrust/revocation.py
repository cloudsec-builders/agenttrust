"""Local revocation state.

The proxy re-reads this file on *every* tool call, so a revocation takes
effect on the next call without restarting anything.

Fail-closed: if the file is missing (after ``agenttrust init`` created it),
unreadable or malformed, :meth:`RevocationStore.is_revoked` raises and the
caller denies the call.
"""

from __future__ import annotations

import datetime as dt
import json
import pathlib
from typing import Any

from .canonical import strict_loads
from .errors import PolicyError, RevocationError
from .fsutil import atomic_write, file_lock
from .timeutil import format_time, utcnow

MAX_REVOCATION_FILE = 8 * 1024 * 1024


class RevocationStore:
    def __init__(self, path: pathlib.Path):
        self.path = path
        self.lock_path = path.with_name(path.name + ".lock")

    def initialize(self) -> None:
        if not self.path.exists():
            self._write({"version": 1, "revoked": {}})

    def _read(self) -> dict[str, Any]:
        try:
            raw = self.path.read_bytes()
        except FileNotFoundError as exc:
            raise RevocationError(f"revocation state {self.path} is missing; run 'agenttrust init'") from exc
        except OSError as exc:
            raise RevocationError(f"cannot read revocation state: {exc}") from exc
        if len(raw) > MAX_REVOCATION_FILE:
            raise RevocationError("revocation state is unexpectedly large")
        try:
            doc = strict_loads(raw)
        except PolicyError as exc:
            raise RevocationError(f"revocation state is corrupt: {exc}") from exc
        if not isinstance(doc, dict) or doc.get("version") != 1 or not isinstance(doc.get("revoked"), dict):
            raise RevocationError("revocation state has an unexpected format")
        return doc

    def _write(self, doc: dict[str, Any]) -> None:
        atomic_write(self.path, (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8"))

    def is_revoked(self, mandate_id: str) -> bool:
        return mandate_id in self._read()["revoked"]

    def get(self, mandate_id: str) -> dict[str, Any] | None:
        return self._read()["revoked"].get(mandate_id)

    def all(self) -> dict[str, Any]:
        return dict(self._read()["revoked"])

    def revoke(self, mandate_id: str, *, reason: str = "", by: str = "", now: dt.datetime | None = None) -> bool:
        """Record a revocation. Returns False if it was already revoked."""
        with file_lock(self.lock_path):
            doc = self._read()
            if mandate_id in doc["revoked"]:
                return False
            doc["revoked"][mandate_id] = {
                "revoked_at": format_time(now or utcnow()),
                "reason": reason[:500],
                "revoked_by": by[:256],
            }
            self._write(doc)
        return True
