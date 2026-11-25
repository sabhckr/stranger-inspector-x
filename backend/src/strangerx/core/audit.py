"""Hash-chained, append-only audit log."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from strangerx.core.ids import utcnow
from strangerx.core.redact import redact_mapping
from strangerx.db.models import AuditLog

GENESIS = "0" * 64
_lock = threading.Lock()


def _ts_str(dt: datetime) -> str:
    if dt.tzinfo is not None:
        dt = dt.astimezone(UTC).replace(tzinfo=None)
    return dt.isoformat(timespec="microseconds")


def _digest(prev: str, ts: datetime, actor: str, action: str, subject: str | None,
            details: dict[str, Any]) -> str:
    payload = json.dumps(
        {"prev": prev, "ts": _ts_str(ts), "actor": actor, "action": action,
         "subject": subject, "details": details},
        sort_keys=True, separators=(",", ":"), default=str,
    )
    return hashlib.sha256(payload.encode()).hexdigest()


def record(session: Session, actor: str, action: str, subject: str | None = None,
           **details: Any) -> AuditLog:
    """Append an audit entry and commit it.

    Serialised by a process lock; the UNIQUE ``prev_hash`` constraint stops two
    processes from forking the chain.
    """
    clean = redact_mapping(details)
    with _lock:
        last = session.scalars(select(AuditLog).order_by(AuditLog.seq.desc()).limit(1)).first()
        prev = last.hash if last else GENESIS
        ts = utcnow()
        entry = AuditLog(ts=ts, actor=actor, action=action, subject=subject, details=clean,
                         prev_hash=prev, hash=_digest(prev, ts, actor, action, subject, clean))
        session.add(entry)
        session.commit()
    return entry


def verify(session: Session) -> dict[str, Any]:
    prev = GENESIS
    count = 0
    for entry in session.scalars(select(AuditLog).order_by(AuditLog.seq)):
        expected = _digest(prev, entry.ts, entry.actor, entry.action, entry.subject, entry.details)
        if entry.prev_hash != prev or entry.hash != expected:
            return {"ok": False, "entries_checked": count, "broken_at_seq": entry.seq}
        prev = entry.hash
        count += 1
    return {"ok": True, "entries_checked": count, "head": prev}
