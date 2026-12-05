"""Local revocation state.

The proxy re-reads this file before every authorization decision and again
immediately before forwarding an allowed call (see docs/THREAT_MODEL.md,
"When revocation takes effect").

State format (version 2)::

    {"version": 2,
     "revoked": {"<mandate_id>": {"revoked_at": ..., "reason": ..., "revoked_by": ...}},
     "revoked_issued_before": "2026-12-03T10:00:00Z"}      # optional cutoff

A mandate is revoked if its id is listed **or** its signed ``issued_at`` is at
or before ``revoked_issued_before``. The cutoff is how recovery and
``agenttrust revoke --all`` revoke mandates that cannot be enumerated (for
example a mandate held in memory by a running proxy whose file was deleted).

Fail-closed rules:

* missing, unreadable, oversized or malformed state -> :class:`RevocationError`
  (callers deny);
* every write builds the complete new state and publishes it with one atomic
  ``os.replace`` while holding the revocation lock, so a reader sees either
  the old state or the new state, never an intermediate one;
* recovery never publishes an empty state for a home that has issued
  mandates before: it publishes a cutoff at the recovery time.

Version 1 files written by 0.2.0 are read without a cutoff. 0.2.0 readers
reject version 2 files, so a still-running 0.2.0 proxy denies instead of
ignoring the cutoff.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import pathlib
import threading
import time
from typing import Any

from .canonical import strict_loads
from .errors import PolicyError, RevocationError
from .fsutil import atomic_write, file_lock
from .timeutil import format_time, parse_time, utcnow

STATE_VERSION = 2
MAX_REVOCATION_FILE = 8 * 1024 * 1024


def _validate(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict) or doc.get("version") not in (1, 2) or not isinstance(doc.get("revoked"), dict):
        raise RevocationError("revocation state has an unexpected format")
    allowed = {"version", "revoked"} | ({"revoked_issued_before", "sequence"} if doc["version"] == 2 else set())
    if set(doc) - allowed:
        raise RevocationError(f"revocation state has unknown fields {sorted(set(doc) - allowed)}")
    seq = doc.get("sequence", 0)
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        raise RevocationError("revocation state has an invalid sequence")
    if "revoked_issued_before" in doc:
        try:
            parse_time(doc["revoked_issued_before"], "revoked_issued_before")
        except PolicyError as exc:
            raise RevocationError(f"revocation state is corrupt: {exc}") from exc
    return doc


# Highest sequence each process has read, per state file. A lower one later means the
# file was rolled back (e.g. an old copy restored); readers then fail closed.
# shortcut: per-process memory only; a restarted broker accepts the state it finds, upgrade to a
# persisted, separately protected high-water mark if restarts can be forced by an attacker.
_SEEN: dict[str, int] = {}
_SEEN_LOCK = threading.Lock()


class RevocationStore:
    def __init__(self, path: pathlib.Path):
        self.path = path
        self.lock_path = path.with_name(path.name + ".lock")

    # ------------------------------------------------------------- reading
    def _read(self) -> dict[str, Any]:
        try:
            raw = self.path.read_bytes()
        except FileNotFoundError as exc:
            raise RevocationError("revocation state is missing; run 'agenttrust init' to recover") from exc
        except OSError as exc:
            raise RevocationError(f"cannot read revocation state: {exc}") from exc
        if len(raw) > MAX_REVOCATION_FILE:
            raise RevocationError("revocation state is unexpectedly large")
        try:
            doc = strict_loads(raw)
        except PolicyError as exc:
            raise RevocationError(f"revocation state is corrupt: {exc}") from exc
        doc = _validate(doc)
        seq = doc.get("sequence", 0)
        with _SEEN_LOCK:
            seen = _SEEN.get(str(self.path), 0)
            if seq < seen:
                raise RevocationError(f"revocation state rolled back (sequence {seq} < {seen})")
            _SEEN[str(self.path)] = seq
        return doc

    def is_revoked(self, mandate_id: str, issued_at: dt.datetime | None = None) -> bool:
        doc = self._read()
        if mandate_id in doc["revoked"]:
            return True
        cutoff = doc.get("revoked_issued_before")
        if cutoff is not None:
            # Without a known issuance time, a cutoff revokes conservatively.
            return issued_at is None or issued_at <= parse_time(cutoff)
        return False

    def cutoff(self) -> str | None:
        return self._read().get("revoked_issued_before")

    def get(self, mandate_id: str) -> dict[str, Any] | None:
        return self._read()["revoked"].get(mandate_id)

    def all(self) -> dict[str, Any]:
        return dict(self._read()["revoked"])

    # ------------------------------------------------------------- writing
    def _publish(self, doc: dict[str, Any]) -> None:
        """Atomically replace the state with a complete, validated document."""
        previous = doc.get("sequence", 0)
        doc = _validate({**doc, "version": STATE_VERSION, "sequence": max(time.time_ns(), previous + 1)})
        atomic_write(self.path, (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8"))

    def create_empty(self) -> bool:
        """Create an empty state for a brand-new home. Never overwrites."""
        with file_lock(self.lock_path):
            if self.path.exists():
                return False
            self._publish({"revoked": {}})
            return True

    def revoke(self, mandate_id: str, *, reason: str = "", by: str = "", now: dt.datetime | None = None) -> bool:
        """Record a revocation. Returns False if it was already revoked."""
        with file_lock(self.lock_path):
            doc = self._read()
            if mandate_id in doc["revoked"]:
                return False
            revoked = dict(doc["revoked"])
            revoked[mandate_id] = {
                "revoked_at": format_time(now or utcnow()),
                "reason": reason[:500],
                "revoked_by": by[:256],
            }
            self._publish({**doc, "revoked": revoked})
        return True

    def revoke_all_issued_before(self, now: dt.datetime | None = None) -> str:
        """Revoke every mandate issued at or before ``now``. Returns the cutoff."""
        with file_lock(self.lock_path):
            doc = self._read()
            cutoff = _later(doc.get("revoked_issued_before"), format_time(now or utcnow()))
            self._publish({**doc, "revoked_issued_before": cutoff})
        return cutoff

    def recover(self, known_ids: list[str], *, now: dt.datetime | None = None, reason: str = "") -> str | None:
        """Rebuild missing or corrupt state conservatively.

        Publishes, in a single atomic step, a state that lists ``known_ids``
        and revokes every mandate issued at or before ``now``. Until the
        publication completes the state stays missing/corrupt, which denies.
        A corrupt file is kept as ``revocations.json.corrupt-<timestamp>``.
        Returns the cutoff, or None if the current state was valid (no-op).
        """
        stamp = now or utcnow()
        with file_lock(self.lock_path):
            try:
                self._read()
                return None
            except RevocationError:
                pass
            if self.path.exists():
                backup = self.path.with_name(f"{self.path.name}.corrupt-{stamp.strftime('%Y%m%dT%H%M%S')}")
                os.replace(self.path, backup)
                # From here until _publish completes, the state is missing: deny.
            cutoff = format_time(stamp)
            entry = {
                "revoked_at": cutoff,
                "reason": (reason or "revocation state recovered")[:500],
                "revoked_by": "agenttrust recovery",
            }
            self._publish(
                {"revoked": {mid: dict(entry) for mid in sorted(set(known_ids))}, "revoked_issued_before": cutoff}
            )
            return cutoff


def _later(a: str | None, b: str) -> str:
    if a is None:
        return b
    return a if parse_time(a) >= parse_time(b) else b
