"""Application services shared by the API and CLI."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from strangerx.agents.hub import AgentHub
from strangerx.agents.tls import ensure_identity
from strangerx.analyzers.webrtc.analysis import analyze_getstats, analyze_sdp
from strangerx.analyzers.webrtc.candidates import visibility_for
from strangerx.analyzers.webrtc.sdp import parse_sdp, redact_sdp
from strangerx.analyzers.webrtc.stats import StatsFormatError, load_getstats
from strangerx.browser.ingest import BrowserIngest
from strangerx.capture.service import CaptureService
from strangerx.core import audit
from strangerx.core.errors import (
    Conflict,
    IntrusivenessDenied,
    NotFound,
    ScopeViolation,
    SixError,
    ValidationFailed,
)
from strangerx.core.ids import new_id, utcnow
from strangerx.core.scope import Intrusiveness, ScopeGuard, ScopeRule
from strangerx.core.settings import Settings
from strangerx.db.models import (
    Assessment,
    AssessmentTask,
    CandidatePair,
    IceCandidate,
    ScopeAuthorization,
    Target,
    WebRTCSession,
)
from strangerx.db.session import Database
from strangerx.events.bus import EventBus
from strangerx.evidence.store import EvidenceStore
from strangerx.findings import engine
from strangerx.modules.base import AssessmentCancelled, ModuleContext
from strangerx.modules.cors_probe import CorsProbeModule
from strangerx.modules.http_surface import HttpSurfaceModule

MODULES = {m.name: m for m in (HttpSurfaceModule(), CorsProbeModule())}


def guard_for_project(session: Session, project_id: str) -> ScopeGuard:
    rules = []
    for a in session.scalars(select(ScopeAuthorization).where(
            ScopeAuthorization.project_id == project_id)):
        rules.append(ScopeRule(
            authorization_id=a.id, host_patterns=tuple(a.host_patterns),
            environment=a.environment,
            max_intrusiveness=Intrusiveness.parse(a.max_intrusiveness),
            schemes=tuple(a.schemes), ports=tuple(a.ports or ()), valid_from=a.valid_from,
            valid_until=a.valid_until, revoked=a.revoked_at is not None))
    return ScopeGuard.from_rules(rules)


@dataclass
class Runtime:
    """Process-wide singletons: database, evidence store, event bus, worker pool."""

    settings: Settings
    db: Database
    store: EvidenceStore
    bus: EventBus
    transport: Any = None  # injectable httpx transport for tests
    tls_fn: Any = None  # injectable TLS collector for tests
    pool: ThreadPoolExecutor = field(default_factory=lambda: ThreadPoolExecutor(
        max_workers=4, thread_name_prefix="six-assess"))
    cancels: dict[str, threading.Event] = field(default_factory=dict)
    browser: BrowserIngest = field(init=False)
    agents: AgentHub = field(init=False)
    captures: CaptureService = field(init=False)

    def __post_init__(self) -> None:
        self.browser = BrowserIngest(self.store, self.bus)
        self.agents = AgentHub(self.db, self.store, self.bus,
                               tls=ensure_identity(self.settings.data_dir,
                                                   self.settings.agent_tls_sans))
        self.captures = CaptureService(self.settings, self.db, self.store, self.bus)
        self.agents.captures = self.captures

    @classmethod
    def create(cls, settings: Settings, transport: Any = None, tls_fn: Any = None) -> Runtime:
        settings.data_dir.mkdir(parents=True, exist_ok=True)
        db = Database(settings.resolved_database_url)
        db.migrate()
        return cls(settings, db, EvidenceStore(settings.data_dir), EventBus(), transport, tls_fn)

    # ------------------------------------------------------------------ assessments

    def start_assessment(self, session: Session, assessment_id: str, actor: str,
                         wait: bool = False) -> Assessment:
        a = session.get(Assessment, assessment_id)
        if a is None:
            raise NotFound(f"assessment {assessment_id} not found")
        if a.status not in ("created",):
            raise Conflict(f"assessment is {a.status}", hint="create a new assessment to re-run")
        guard = guard_for_project(session, a.project_id)
        # Pre-flight: every (module, target) must be in scope before anything runs.
        problems = []
        for tid in a.target_ids:
            t = session.get(Target, tid)
            if t is None:
                problems.append({"target_id": tid, "error": "target not found"})
                continue
            for m in a.modules:
                mod = MODULES[m]
                d = guard.evaluate(t.base_url, mod.intrusiveness)
                if not d.allowed:
                    problems.append({"target": t.base_url, "module": m, "reason": d.reason})
        if problems:
            audit.record(session, actor, "assessment.preflight_denied", a.id, problems=problems)
            first = problems[0]
            err_cls = IntrusivenessDenied if "intrusiveness" in str(first.get("reason")) \
                else ScopeViolation
            raise err_cls("assessment pre-flight failed: not every target is authorized for "
                          "every selected module",
                          hint="add or extend a scope authorization, or deselect modules",
                          problems=problems)
        a.status, a.started_at = "running", utcnow()
        tasks = []
        for tid in a.target_ids:
            for m in a.modules:
                task = AssessmentTask(id=new_id("task"), assessment_id=a.id, module=m,
                                      target_id=tid, status="pending")
                session.add(task)
                tasks.append(task.id)
        session.commit()
        audit.record(session, actor, "assessment.started", a.id, modules=a.modules,
                     targets=a.target_ids)
        self.bus.publish(session, kind="assessment.started", assessment_id=a.id,
                         summary=f"Assessment '{a.name}' started",
                         data={"modules": a.modules, "tasks": len(tasks)})
        cancel = threading.Event()
        self.cancels[a.id] = cancel
        fut = self.pool.submit(self._run, a.id, tasks, cancel)
        if wait:
            fut.result()
            session.refresh(a)
        return a

    def cancel_assessment(self, session: Session, assessment_id: str, actor: str) -> None:
        ev = self.cancels.get(assessment_id)
        if ev is None:
            raise Conflict("assessment is not running in this process")
        ev.set()
        audit.record(session, actor, "assessment.cancel_requested", assessment_id)

    def _run(self, assessment_id: str, task_ids: list[str], cancel: threading.Event) -> None:
        with self.db.session() as s:
            a = s.get(Assessment, assessment_id)
            assert a is not None
            guard = guard_for_project(s, a.project_id)
            failed = cancelled = 0
            for tid in task_ids:
                task = s.get(AssessmentTask, tid)
                assert task is not None
                if cancel.is_set():
                    task.status, task.error = "cancelled", {"code": "cancelled",
                                                            "message": "cancelled before start"}
                    s.commit()
                    cancelled += 1
                    continue
                target = s.get(Target, task.target_id)
                assert target is not None
                mod = MODULES[task.module]
                task.status, task.started_at = "running", utcnow()
                s.commit()
                self.bus.publish(s, kind="module.started", assessment_id=a.id,
                                 summary=f"{mod.title} → {target.base_url}",
                                 data={"task_id": task.id, "module": mod.name})
                ctx = ModuleContext(s, self.bus, self.store, guard, self.settings, a.project_id,
                                    a.id, target, cancel, self.transport, self.tls_fn)
                try:
                    out = mod.run(ctx)
                    res = engine.process(s, self.bus, project_id=a.project_id,
                                         assessment_id=a.id, observations=out.observations)
                    task.summary = {**out.summary, "new_findings": len(res.new_findings),
                                    "reobserved_findings": len(res.reobserved),
                                    "evidence": len(ctx.evidence_ids),
                                    "step_errors": out.errors}
                    task.status = "ok"
                except AssessmentCancelled:
                    task.status = "cancelled"
                    task.error = {"code": "cancelled", "message": "cancelled by operator"}
                    cancelled += 1
                except SixError as exc:
                    s.rollback()
                    task.status, task.error = "failed", exc.to_dict()
                    failed += 1
                except Exception as exc:  # noqa: BLE001 — record, never swallow
                    s.rollback()
                    task.status = "failed"
                    task.error = {"code": "internal_error", "message": f"{type(exc).__name__}: {exc}",
                                  "hint": "see controller logs; this is a SIX defect"}
                    failed += 1
                task.finished_at = utcnow()
                s.commit()
                self.bus.publish(s, kind="module.finished", assessment_id=a.id,
                                 severity="info" if task.status == "ok" else "medium",
                                 summary=f"{mod.title}: {task.status}",
                                 data={"task_id": task.id, "status": task.status,
                                       "error": task.error, "summary": task.summary})
            if cancelled:
                a.status = "cancelled"
            elif failed == len(task_ids):
                a.status = "failed"
            elif failed:
                a.status = "completed_with_errors"
            else:
                a.status = "completed"
            a.finished_at = utcnow()
            s.commit()
            self.cancels.pop(a.id, None)
            self.bus.publish(s, kind="assessment.finished", assessment_id=a.id,
                             summary=f"Assessment '{a.name}' {a.status}",
                             data={"status": a.status, "failed_tasks": failed})
            audit.record(s, "system", "assessment.finished", a.id, status=a.status)

    # ------------------------------------------------------------------ WebRTC import

    def import_webrtc(self, session: Session, *, project_id: str, kind: str, content: bytes,
                      endpoint_id: str | None, label: str | None, sdp_side: str = "local",
                      assessment_id: str | None = None, actor: str = "operator") -> dict[str, Any]:
        if kind not in ("getstats", "sdp"):
            raise ValidationFailed("kind must be 'getstats' or 'sdp'")
        if len(content) > 50 * 1024 * 1024:
            raise ValidationFailed("file larger than 50 MB")
        if kind == "sdp":
            return self._import_sdp(session, project_id, content, endpoint_id, label, sdp_side,
                                    assessment_id, actor)
        try:
            pcs = load_getstats(content)
        except StatsFormatError as exc:
            raise ValidationFailed(f"getStats import failed: {exc}",
                                   hint="export with JSON.stringify([...(await pc.getStats())"
                                        ".values()]) or a chrome://webrtc-internals dump") from exc
        # Candidate addresses are personal data of the test devices: store encrypted.
        ev = self.store.put(session, content, media_type="application/json", kind="getstats",
                            source="import:getstats", description=label or "getStats export",
                            encrypted=True, project_id=project_id, assessment_id=assessment_id,
                            endpoint_id=endpoint_id)
        session.commit()
        sessions_out = []
        all_obs = []
        for pc in pcs:
            an = analyze_getstats(pc, endpoint_id, ev.id)
            ws = WebRTCSession(id=new_id("rtc"), assessment_id=assessment_id,
                               endpoint_id=endpoint_id, source="getstats_import",
                               label=(label + " · " if label else "") + pc.label,
                               selected_pair_id=an.selected.stats_id if an.selected else None,
                               summary=an.summary(), evidence_id=ev.id)
            session.add(ws)
            session.flush()
            for c in an.candidates:
                session.add(IceCandidate(
                    id=new_id("ice"), session_id=ws.id, stats_id=c.stats_id, side=c.side,
                    candidate_type=c.candidate_type, protocol=c.protocol, address=c.address,
                    address_class=c.address_class, port=c.port, relay_protocol=c.relay_protocol,
                    network_type=c.network_type,
                    visible_to=visibility_for(c, signaled=c.side == "remote")))
            for p in an.pairs:
                session.add(CandidatePair(
                    id=new_id("pair"), session_id=ws.id, stats_id=p.stats_id,
                    local_candidate_stats_id=p.local_id, remote_candidate_stats_id=p.remote_id,
                    state=p.state, nominated=p.nominated, selected=p.selected,
                    current_rtt=p.current_rtt, bytes_sent=p.bytes_sent,
                    bytes_received=p.bytes_received))
            session.commit()
            self.bus.publish(session, kind="webrtc.session_imported", assessment_id=assessment_id,
                             endpoint_id=endpoint_id, summary=f"WebRTC stats imported: {ws.label}",
                             data=ws.summary, evidence_ids=[ev.id])
            sessions_out.append(ws.id)
            all_obs += an.observations
        res = engine.process(session, self.bus, project_id=project_id,
                             assessment_id=assessment_id, observations=all_obs,
                             endpoint_id=endpoint_id)
        audit.record(session, actor, "webrtc.imported", ev.id, kind="getstats",
                     sessions=sessions_out, endpoint_id=endpoint_id)
        return {"evidence_id": ev.id, "session_ids": sessions_out,
                "observations": len(res.observations),
                "new_findings": [f.id for f in res.new_findings],
                "reobserved_findings": [f.id for f in res.reobserved]}

    def _import_sdp(self, session: Session, project_id: str, content: bytes,
                    endpoint_id: str | None, label: str | None, side: str,
                    assessment_id: str | None, actor: str) -> dict[str, Any]:
        if side not in ("local", "remote"):
            raise ValidationFailed("sdp_side must be 'local' or 'remote'")
        try:
            text = content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValidationFailed("SDP must be UTF-8 text") from exc
        parsed = parse_sdp(text, side)
        if not parsed.media and not parsed.candidates:
            raise ValidationFailed("no SDP media sections or candidates found",
                                   hint="paste the full offer/answer starting with 'v=0'")
        ev = self.store.put(session, redact_sdp(text).encode(), media_type="application/sdp",
                            kind="sdp", source="import:sdp",
                            description=label or f"{side} SDP", encrypted=True,
                            project_id=project_id, assessment_id=assessment_id,
                            endpoint_id=endpoint_id)
        session.commit()
        asset = f"sdp:{label or side}"
        obs = analyze_sdp(parsed, asset, endpoint_id, ev.id)
        res = engine.process(session, self.bus, project_id=project_id,
                             assessment_id=assessment_id, observations=obs,
                             endpoint_id=endpoint_id)
        audit.record(session, actor, "webrtc.imported", ev.id, kind="sdp", side=side)
        return {"evidence_id": ev.id, "parsed": parsed.to_dict(),
                "observations": len(res.observations),
                "new_findings": [f.id for f in res.new_findings],
                "reobserved_findings": [f.id for f in res.reobserved]}
