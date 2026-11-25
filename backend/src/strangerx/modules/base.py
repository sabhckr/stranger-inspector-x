"""Assessment module interface."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Protocol

from sqlalchemy.orm import Session

from strangerx.analyzers.base import Obs
from strangerx.core.scope import Intrusiveness, ScopeGuard
from strangerx.core.settings import Settings
from strangerx.db.models import Target
from strangerx.events.bus import EventBus
from strangerx.evidence.store import EvidenceStore


@dataclass
class ModuleContext:
    session: Session
    bus: EventBus
    store: EvidenceStore
    guard: ScopeGuard
    settings: Settings
    project_id: str
    assessment_id: str
    target: Target
    cancel: threading.Event = field(default_factory=threading.Event)
    transport: Any = None  # optional httpx transport (tests)
    tls_fn: Any = None  # optional replacement for collectors.http.collect_tls (tests)
    evidence_ids: list[str] = field(default_factory=list)

    def sink(self, data: bytes, media_type: str, kind: str, description: str) -> str:
        row = self.store.put(self.session, data, media_type=media_type, kind=kind,
                             source=f"module:{kind}", description=description,
                             project_id=self.project_id, assessment_id=self.assessment_id)
        self.session.commit()
        self.evidence_ids.append(row.id)
        return row.id

    def publish(self, kind: str, summary: str, **kw: Any) -> None:
        self.bus.publish(self.session, kind=kind, summary=summary,
                         assessment_id=self.assessment_id, **kw)

    def check_cancel(self) -> None:
        if self.cancel.is_set():
            raise AssessmentCancelled()


class AssessmentCancelled(Exception):
    pass


@dataclass
class ModuleOutput:
    observations: list[Obs] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    # Non-fatal problems (a sub-step failed). Recorded on the task, never discarded.
    errors: list[dict[str, Any]] = field(default_factory=list)


class AssessmentModule(Protocol):
    name: str
    title: str
    description: str
    intrusiveness: Intrusiveness
    target_kinds: tuple[str, ...]

    def run(self, ctx: ModuleContext) -> ModuleOutput: ...
