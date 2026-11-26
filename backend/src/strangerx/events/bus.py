"""Event bus: persist normalized events, then fan out to live subscribers.

Publishing is thread-safe (assessment modules run in worker threads). Each
subscriber has two queues:

* ``telemetry`` — bounded; when full the oldest item is dropped and the drop is
  counted and reported to the subscriber in the next message (``dropped``).
* ``finding`` — larger bound; never dropped silently. If it overflows the
  subscriber is marked ``overflowed`` and the WebSocket handler tells the
  client to resync from ``GET /api/events``.
"""

from __future__ import annotations

import asyncio
import contextlib
import threading
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from strangerx.core.ids import new_id, utcnow
from strangerx.core.redact import redact_mapping
from strangerx.db.models import Event

TELEMETRY_QUEUE = 1000
FINDING_QUEUE = 10000


def event_to_dict(ev: Event) -> dict[str, Any]:
    ts = ev.ts
    return {
        "id": ev.id,
        "ts": ts.isoformat() if isinstance(ts, datetime) else ts,
        "assessment_id": ev.assessment_id,
        "endpoint_id": ev.endpoint_id,
        "channel": ev.channel,
        "kind": ev.kind,
        "severity": ev.severity,
        "summary": ev.summary,
        "data": ev.data,
        "evidence_ids": ev.evidence_ids,
    }


@dataclass(eq=False)  # identity-hashed: kept in a set
class Subscription:
    telemetry: asyncio.Queue[dict[str, Any]] = field(
        default_factory=lambda: asyncio.Queue(TELEMETRY_QUEUE))
    finding: asyncio.Queue[dict[str, Any]] = field(
        default_factory=lambda: asyncio.Queue(FINDING_QUEUE))
    dropped: int = 0
    overflowed: bool = False

    def offer(self, payload: dict[str, Any]) -> None:
        if payload["channel"] == "finding":
            try:
                self.finding.put_nowait(payload)
            except asyncio.QueueFull:
                self.overflowed = True
            return
        if self.telemetry.full():
            with contextlib.suppress(asyncio.QueueEmpty):
                self.telemetry.get_nowait()
                self.dropped += 1
        self.telemetry.put_nowait(payload)

    async def next(self) -> dict[str, Any]:
        """Findings first, then telemetry."""
        while True:
            if not self.finding.empty():
                return self.finding.get_nowait()
            if not self.telemetry.empty():
                return self.telemetry.get_nowait()
            f = asyncio.ensure_future(self.finding.get())
            t = asyncio.ensure_future(self.telemetry.get())
            done, pending = await asyncio.wait({f, t}, return_when=asyncio.FIRST_COMPLETED)
            for p in pending:
                p.cancel()
            # Put back anything we took but are not returning yet.
            results = [d.result() for d in done]
            first = next((r for r in results if r["channel"] == "finding"), results[0])
            for r in results:
                if r is not first:
                    self.offer(r)
            return first


class EventBus:
    def __init__(self) -> None:
        self._subs: set[Subscription] = set()
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def subscribe(self) -> Subscription:
        sub = Subscription()
        with self._lock:
            self._subs.add(sub)
        return sub

    def unsubscribe(self, sub: Subscription) -> None:
        with self._lock:
            self._subs.discard(sub)

    @property
    def subscriber_count(self) -> int:
        return len(self._subs)

    def publish(self, session: Session, *, kind: str, summary: str,
                assessment_id: str | None = None, endpoint_id: str | None = None,
                severity: str = "info", channel: str = "telemetry",
                data: dict[str, Any] | None = None,
                evidence_ids: list[str] | None = None) -> dict[str, Any]:
        ev = Event(id=new_id("evt"), ts=utcnow(), assessment_id=assessment_id,
                   endpoint_id=endpoint_id, channel=channel, kind=kind, severity=severity,
                   summary=summary[:500], data=redact_mapping(data or {}),
                   evidence_ids=evidence_ids or [])
        session.add(ev)
        session.commit()
        payload = event_to_dict(ev)
        self._fanout(payload)
        return payload

    def pulse(self, *, kind: str, summary: str, data: dict[str, Any],
              endpoint_id: str | None = None) -> None:
        """Live, *not persisted* status (e.g. a running capture's real packet counter).

        Delivered on the droppable telemetry queue with channel ``pulse``; clients show the
        latest value and never add pulses to the event timeline.
        """
        self._fanout({"id": new_id("pulse"), "ts": utcnow().isoformat(), "assessment_id": None,
                      "endpoint_id": endpoint_id, "channel": "pulse", "kind": kind,
                      "severity": "info", "summary": summary[:500], "data": data,
                      "evidence_ids": []})

    def _fanout(self, payload: dict[str, Any]) -> None:
        with self._lock:
            subs = list(self._subs)
        if not subs or self._loop is None or self._loop.is_closed():
            return
        for sub in subs:
            try:
                running = asyncio.get_running_loop()
            except RuntimeError:
                running = None
            if running is self._loop:
                sub.offer(payload)
            else:
                self._loop.call_soon_threadsafe(sub.offer, payload)
