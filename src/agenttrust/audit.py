"""Hash-chained local decision log (JSONL).

Each record carries ``seq``, ``prev_hash`` and ``hash`` where
``hash = sha256(canonical_json(record without "hash"))``. ``agenttrust log
verify`` recomputes the chain.

What this gives you: detection of truncation in the middle, edited or
re-ordered records, and accidental corruption, *as long as the attacker does
not rewrite the whole chain*. Anyone with write access to the file can
recompute every hash, so this is a **decision log, not tamper-proof audit
evidence**. Ship the records to an append-only store you control if you need
evidence (see docs/ROADMAP.md).

Secrets: raw tool arguments are never written. Only argument names, a SHA-256
digest of the arguments and the values of policy-constrained arguments
(redacted when they look like credentials) are recorded.
"""

from __future__ import annotations

import contextlib
import json
import os
import pathlib
import re
import uuid
from collections import deque
from collections.abc import Iterator
from typing import Any

from .canonical import canonical_dumps, sha256_hex, strict_loads
from .errors import AuditError, PolicyError
from .fsutil import ensure_private_dir, file_lock
from .timeutil import format_time, utcnow

GENESIS = "0" * 64
MAX_LOGGED_VALUE = 200

_SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ASIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"xox[abpr]-[A-Za-z0-9-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key)\s*[:=]"),
]


def redact_value(value: Any) -> Any:
    """Return a loggable representation of a constrained argument value."""
    if isinstance(value, (bool, int)) or value is None:
        return value
    if isinstance(value, str) and len(value) <= MAX_LOGGED_VALUE and not any(p.search(value) for p in _SECRET_PATTERNS):
        return value
    return {"redacted": True, "sha256": sha256_hex(value)}


def _last_record(path: pathlib.Path) -> dict[str, Any] | None:
    """Read the final line efficiently (the log can grow large)."""
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return None
    if size == 0:
        return None
    with open(path, "rb") as fh:
        chunk = 65536
        data = b""
        pos = size
        while pos > 0:
            step = min(chunk, pos)
            pos -= step
            fh.seek(pos)
            data = fh.read(step) + data
            lines = data.rstrip(b"\n").split(b"\n")
            if len(lines) > 1 or pos == 0:
                last = lines[-1]
                break
        else:  # pragma: no cover
            return None
    try:
        record = strict_loads(last)
    except PolicyError as exc:
        raise AuditError(f"decision log tail is corrupt: {exc}") from exc
    if not isinstance(record, dict) or "hash" not in record or "seq" not in record:
        raise AuditError("decision log tail is not a chained record")
    return record


class DecisionLog:
    def __init__(self, path: pathlib.Path):
        self.path = path
        self.lock_path = path.with_name(path.name + ".lock")

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        """Append one event; raise AuditError on any failure (callers deny)."""
        try:
            ensure_private_dir(self.path.parent)
            with file_lock(self.lock_path):
                last = _last_record(self.path)
                record = {
                    "seq": (last["seq"] + 1) if last else 1,
                    "event_id": str(uuid.uuid4()),
                    "timestamp": format_time(utcnow()),
                    **event,
                    "prev_hash": last["hash"] if last else GENESIS,
                }
                record["hash"] = sha256_hex(record)
                line = canonical_dumps(record) + "\n"
                flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(self.path, flags, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as fh:
                    fh.write(line)
                    fh.flush()
                    os.fsync(fh.fileno())
                return record
        except AuditError:
            raise
        except (OSError, ValueError, TypeError, KeyError) as exc:
            raise AuditError(f"cannot write decision log {self.path}: {exc}") from exc

    def records(self) -> Iterator[dict[str, Any]]:
        if not self.path.exists():
            return
        with open(self.path, encoding="utf-8") as fh:
            for number, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                try:
                    yield strict_loads(line)
                except PolicyError as exc:
                    raise AuditError(f"line {number} is not valid JSON: {exc}") from exc

    def tail(self, count: int) -> list[dict[str, Any]]:
        return list(deque(self.records(), maxlen=max(count, 0)))

    def verify(self) -> tuple[int, str]:
        """Verify the whole chain. Returns (record_count, head_hash) or raises AuditError."""
        prev = GENESIS
        count = 0
        for record in self.records():
            count += 1
            if not isinstance(record, dict):
                raise AuditError(f"record {count} is not an object")
            if record.get("seq") != count:
                raise AuditError(f"record {count}: sequence number {record.get('seq')!r} out of order")
            if record.get("prev_hash") != prev:
                raise AuditError(f"record {count}: chain broken (prev_hash mismatch)")
            claimed = record.get("hash")
            body = {k: v for k, v in record.items() if k != "hash"}
            if sha256_hex(body) != claimed:
                raise AuditError(f"record {count}: content hash mismatch (record modified)")
            prev = claimed
        return count, prev


def format_record(record: dict[str, Any]) -> str:
    """One-line human summary for ``agenttrust log``.

    ``authorization`` lines are decisions, ``forward`` lines say whether the
    request was written to the downstream server, and ``outcome`` lines say
    what the downstream server reported. Only an ``outcome`` of ``completed``
    indicates (by the server's own claim) that the operation ran.
    """
    kind = record.get("event", "?")
    ts = record.get("timestamp", "")
    call = str(record.get("call_id") or "")[:8]
    if kind in ("authorization", "tool_call"):
        decision = record.get("decision", "?").upper()
        values = record.get("constrained_values") or {}
        parts = [f"{ts} {decision:5} {record.get('tool')}"]
        parts += [f"{k}={json.dumps(v, ensure_ascii=False)}" for k, v in values.items()]
        parts.append(f"reason={record.get('reason')}")
        if call:
            parts.append(f"call={call}")
        parts.append(f"mandate={record.get('mandate_id')}")
        return " ".join(parts)
    if kind == "forward":
        label = "FWD" if record.get("status") == "forwarded" else "ABORT"
        extra = f" reason={record.get('reason')}" if record.get("reason") else ""
        return f"{ts} {label:5} {record.get('tool')} call={call}{extra}"
    if kind == "outcome":
        extra = " (mandate revoked since)" if record.get("mandate_revoked_at_outcome") else ""
        return f"{ts} {'OUT':5} {record.get('tool')} outcome={record.get('outcome')} call={call}{extra}"
    extras = {k: record[k] for k in ("mandate_id", "reason", "method", "detail") if k in record}
    return f"{ts} {kind} " + " ".join(f"{k}={v}" for k, v in extras.items())


@contextlib.contextmanager
def suppress_audit_errors() -> Iterator[None]:
    """Only for *informational* events whose loss cannot grant access."""
    with contextlib.suppress(AuditError):
        yield
