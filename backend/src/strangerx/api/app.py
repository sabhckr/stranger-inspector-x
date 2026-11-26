"""FastAPI application: REST API, WebSocket/SSE event streams, health and diagnostics."""

from __future__ import annotations

import asyncio
import json
import platform
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Annotated, Any

from fastapi import (
    APIRouter,
    FastAPI,
    File,
    Form,
    Query,
    Request,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response, StreamingResponse
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session
from starlette.middleware.trustedhost import TrustedHostMiddleware

from strangerx import __version__
from strangerx.api import schemas as S
from strangerx.api.agents import router as agents_router
from strangerx.api.captures import router as captures_router
from strangerx.api.deps import DB
from strangerx.api.extension import ext as ext_router
from strangerx.api.extension import operator as ext_operator_router
from strangerx.core import audit
from strangerx.core.errors import Conflict, NotFound, SixError, ValidationFailed
from strangerx.core.ids import new_id, utcnow
from strangerx.core.scope import Intrusiveness
from strangerx.core.settings import Settings, get_settings
from strangerx.db.models import (
    Assessment,
    BrowserSession,
    CandidatePair,
    Capture,
    Endpoint,
    Event,
    Evidence,
    Finding,
    FindingEvidence,
    IceCandidate,
    Observation,
    Project,
    ScopeAuthorization,
    Target,
    VerificationRecord,
    WebRTCSession,
)
from strangerx.events.bus import event_to_dict
from strangerx.findings.engine import finding_event_data
from strangerx.services import MODULES, Runtime, guard_for_project

CSRF_HEADER = "x-six-client"



def create_app(settings: Settings | None = None, runtime: Runtime | None = None) -> FastAPI:
    settings = settings or get_settings()
    rt = runtime or Runtime.create(settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        rt.bus.bind_loop(asyncio.get_running_loop())
        await asyncio.to_thread(rt.captures.recover)
        yield
        await asyncio.to_thread(rt.captures.shutdown)
        rt.pool.shutdown(wait=False, cancel_futures=True)

    app = FastAPI(title="Stranger Inspector X", version=__version__, lifespan=lifespan,
                  description="Controller API for authorized black-box assessments.")
    app.state.runtime = rt
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)
    app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins,
                       allow_methods=["GET", "POST", "PATCH"],
                       allow_headers=["content-type", "authorization", CSRF_HEADER], allow_credentials=False)

    @app.middleware("http")
    async def csrf_guard(request: Request, call_next: Any) -> Response:
        # A custom header forces a CORS preflight, which foreign origins fail.
        if request.method not in ("GET", "HEAD", "OPTIONS") and \
                request.headers.get(CSRF_HEADER) != "1":
            return JSONResponse(status_code=403, content={
                "code": "csrf_header_missing",
                "message": f"state-changing requests must send '{CSRF_HEADER}: 1'",
                "hint": "use the dashboard or add the header to scripted calls"})
        return await call_next(request)

    @app.exception_handler(SixError)
    async def six_error(_r: Request, exc: SixError) -> JSONResponse:
        return JSONResponse(status_code=exc.http_status, content=exc.to_dict())

    @app.exception_handler(PermissionError)
    async def perm_error(_r: Request, exc: PermissionError) -> JSONResponse:
        return JSONResponse(status_code=409, content={"code": "append_only", "message": str(exc)})

    api = APIRouter(prefix="/api")

    def _get(s: Session, model: Any, id_: str) -> Any:
        obj = s.get(model, id_)
        if obj is None:
            raise NotFound(f"{model.__tablename__[:-1]} {id_} not found")
        return obj

    # ------------------------------------------------------------------ health

    @api.get("/health")
    def health(s: DB) -> dict[str, Any]:
        s.execute(text("SELECT 1"))
        return {"status": "ok", "version": __version__}

    @api.get("/diagnostics")
    def diagnostics(s: DB) -> dict[str, Any]:
        checks: list[dict[str, Any]] = []

        def check(name: str, fn: Any) -> None:
            try:
                ok, detail = fn()
                checks.append({"name": name, "ok": ok, "detail": detail})
            except Exception as exc:  # noqa: BLE001 — diagnostics must report, not crash
                checks.append({"name": name, "ok": False, "detail": f"{type(exc).__name__}: {exc}"})

        check("database", lambda: (True, s.execute(
            text("SELECT version_num FROM alembic_version")).scalar_one()))
        check("evidence_store_writable", lambda: (
            (rt.store.root.exists() and _writable(rt.store.root)), str(rt.store.root)))
        check("audit_chain", lambda: (lambda r: (r["ok"], r))(audit.verify(s)))
        tl = rt.captures.tools()
        check("tshark", lambda: (tl.can_analyze, f"{tl.tshark} {tl.tshark_version}"
                                 if tl.can_analyze else "not installed — capture analysis "
                                 "unavailable (install Wireshark's command-line tools)"))
        check("dumpcap", lambda: (tl.can_capture, f"{tl.dumpcap} {tl.dumpcap_version}"
                                  if tl.can_capture else "not installed — live capture unavailable"))
        check("event_subscribers", lambda: (True, rt.bus.subscriber_count))
        return {"version": __version__, "python": sys.version.split()[0],
                "platform": platform.platform(), "checks": checks,
                "ok": all(c["ok"] for c in checks if c["name"] not in ("tshark", "dumpcap"))}

    @api.get("/modules", response_model=list[S.ModuleInfo])
    def modules() -> list[S.ModuleInfo]:
        return [S.ModuleInfo(name=m.name, title=m.title, description=m.description,
                             intrusiveness=m.intrusiveness.name,
                             target_kinds=list(m.target_kinds)) for m in MODULES.values()]

    @api.get("/overview")
    def overview(s: DB, project_id: str | None = None) -> dict[str, Any]:
        def count(model: Any, *where: Any) -> int:
            q = select(func.count()).select_from(model)
            for w in where:
                q = q.where(w)
            return int(s.scalar(q) or 0)

        fwhere = [Finding.project_id == project_id] if project_id else []
        sev = {k: v for k, v in s.execute(
            select(Finding.severity, func.count()).where(
                Finding.status.in_(("confirmed", "needs_verification", "potential")), *fwhere)
            .group_by(Finding.severity)).all()}
        by_status = {k: v for k, v in s.execute(
            select(Finding.status, func.count()).where(*fwhere).group_by(Finding.status)).all()}
        awhere = [Assessment.project_id == project_id] if project_id else []
        running = s.scalars(select(Assessment).where(Assessment.status == "running", *awhere)
                            .order_by(Assessment.started_at.desc())).all()
        task_health = {k: v for k, v in s.execute(text(
            "SELECT status, count(*) FROM assessment_tasks GROUP BY status")).all()}
        privacy = count(Observation, Observation.status == "exposure")
        return {
            "projects": count(Project),
            "active_assessments": [{"id": a.id, "name": a.name, "started_at": a.started_at,
                                    "project_id": a.project_id} for a in running],
            "assessments_total": count(Assessment, *awhere),
            "endpoints": count(Endpoint),
            "connected_agents": rt.agents.connected_count(),
            "capture_status": {
                "available": rt.captures.tools().can_analyze,
                "live_available": rt.captures.tools().can_capture,
                "running": len(rt.captures.live),
                "captures": s.scalar(select(func.count()).select_from(Capture)) or 0},
            "findings_by_status": by_status,
            "open_findings_by_severity": sev,
            "confirmed_findings": by_status.get("confirmed", 0),
            "potential_findings": by_status.get("potential", 0)
            + by_status.get("needs_verification", 0),
            "privacy_observations": privacy,
            "evidence_count": count(Evidence, *([Evidence.project_id == project_id]
                                                if project_id else [])),
            "webrtc_sessions": count(WebRTCSession),
            "browser_sessions_active": count(BrowserSession, BrowserSession.status == "active"),
            "task_health": task_health,
            "live_subscribers": rt.bus.subscriber_count,
        }

    # ------------------------------------------------------------------ projects & scope

    @api.post("/projects", response_model=S.ProjectOut, status_code=201)
    def create_project(body: S.ProjectIn, s: DB) -> Project:
        if s.scalar(select(Project).where(Project.name == body.name)):
            raise Conflict(f"project '{body.name}' already exists")
        p = Project(id=new_id("prj"), name=body.name, description=body.description)
        s.add(p)
        s.commit()
        audit.record(s, "operator", "project.created", p.id, name=p.name)
        return p

    @api.get("/projects", response_model=list[S.ProjectOut])
    def list_projects(s: DB) -> list[Project]:
        return list(s.scalars(select(Project).order_by(Project.created_at.desc())))

    @api.get("/projects/{project_id}", response_model=S.ProjectOut)
    def get_project(project_id: str, s: DB) -> Project:
        return _get(s, Project, project_id)

    @api.post("/projects/{project_id}/targets", response_model=S.TargetOut, status_code=201)
    def create_target(project_id: str, body: S.TargetIn, s: DB) -> Target:
        _get(s, Project, project_id)
        t = Target(id=new_id("tgt"), project_id=project_id, name=body.name,
                   base_url=str(body.base_url), kind=body.kind)
        s.add(t)
        s.commit()
        decision = guard_for_project(s, project_id).evaluate(t.base_url)
        audit.record(s, "operator", "target.created", t.id, url=t.base_url,
                     in_scope=decision.allowed)
        return t

    @api.get("/projects/{project_id}/targets", response_model=list[S.TargetOut])
    def list_targets(project_id: str, s: DB) -> list[Target]:
        return list(s.scalars(select(Target).where(Target.project_id == project_id)))

    @api.post("/projects/{project_id}/authorizations", response_model=S.AuthorizationOut,
              status_code=201)
    def create_authorization(project_id: str, body: S.AuthorizationIn, s: DB) -> Any:
        _get(s, Project, project_id)
        if body.max_intrusiveness == "intrusive" and body.environment == "production":
            raise ValidationFailed("intrusive testing cannot be authorized for production",
                                   hint="use environment 'staging' or 'lab'")
        if body.valid_until and body.valid_from and body.valid_until <= body.valid_from:
            raise ValidationFailed("valid_until must be after valid_from")
        a = ScopeAuthorization(id=new_id("auth"), project_id=project_id, **body.model_dump())
        s.add(a)
        s.commit()
        audit.record(s, "operator", "scope.authorized", a.id, **body.model_dump(mode="json"))
        return a

    @api.get("/projects/{project_id}/authorizations", response_model=list[S.AuthorizationOut])
    def list_authorizations(project_id: str, s: DB) -> list[ScopeAuthorization]:
        return list(s.scalars(select(ScopeAuthorization).where(
            ScopeAuthorization.project_id == project_id)
            .order_by(ScopeAuthorization.created_at.desc())))

    @api.post("/authorizations/{auth_id}/revoke", response_model=S.AuthorizationOut)
    def revoke_authorization(auth_id: str, s: DB) -> Any:
        a = _get(s, ScopeAuthorization, auth_id)
        if a.revoked_at is None:
            a.revoked_at = utcnow()
            s.commit()
            audit.record(s, "operator", "scope.revoked", a.id)
        return a

    @api.post("/projects/{project_id}/scope/evaluate")
    def evaluate_scope(project_id: str, body: S.ScopeEvalIn, s: DB) -> dict[str, Any]:
        d = guard_for_project(s, project_id).evaluate(body.url,
                                                      Intrusiveness[body.intrusiveness])
        return {"allowed": d.allowed, "reason": d.reason, "authorization_id": d.authorization_id}

    # ------------------------------------------------------------------ assessments

    def _assessment_out(a: Assessment) -> S.AssessmentOut:
        out = S.AssessmentOut.model_validate(a)
        out.tasks = [S.TaskOut.model_validate(t) for t in a.tasks]
        return out

    @api.post("/projects/{project_id}/assessments", response_model=S.AssessmentOut,
              status_code=201)
    def create_assessment(project_id: str, body: S.AssessmentIn, s: DB) -> S.AssessmentOut:
        _get(s, Project, project_id)
        unknown = [m for m in body.modules if m not in MODULES]
        if unknown:
            raise ValidationFailed(f"unknown modules {unknown}",
                                   hint=f"available: {sorted(MODULES)}")
        for tid in body.target_ids:
            t = _get(s, Target, tid)
            if t.project_id != project_id:
                raise ValidationFailed(f"target {tid} belongs to another project")
        a = Assessment(id=new_id("asm"), project_id=project_id, name=body.name,
                       modules=body.modules, target_ids=body.target_ids)
        s.add(a)
        s.commit()
        audit.record(s, "operator", "assessment.created", a.id, modules=body.modules)
        return _assessment_out(a)

    @api.get("/assessments", response_model=list[S.AssessmentOut])
    def list_assessments(s: DB, project_id: str | None = None,
                         limit: int = Query(100, le=500)) -> list[S.AssessmentOut]:
        q = select(Assessment).order_by(Assessment.created_at.desc()).limit(limit)
        if project_id:
            q = q.where(Assessment.project_id == project_id)
        return [_assessment_out(a) for a in s.scalars(q)]

    @api.get("/assessments/{assessment_id}", response_model=S.AssessmentOut)
    def get_assessment(assessment_id: str, s: DB) -> S.AssessmentOut:
        return _assessment_out(_get(s, Assessment, assessment_id))

    @api.post("/assessments/{assessment_id}/start", response_model=S.AssessmentOut)
    def start_assessment(assessment_id: str, s: DB,
                         wait: bool = False) -> S.AssessmentOut:
        a = rt.start_assessment(s, assessment_id, "operator", wait=wait)
        s.refresh(a)
        return _assessment_out(a)

    @api.post("/assessments/{assessment_id}/cancel")
    def cancel_assessment(assessment_id: str, s: DB) -> dict[str, str]:
        rt.cancel_assessment(s, assessment_id, "operator")
        return {"status": "cancel_requested"}

    # ------------------------------------------------------------------ findings

    def _evidence_ids(s: Session, fid: str) -> list[str]:
        return list(s.scalars(select(FindingEvidence.evidence_id)
                              .where(FindingEvidence.finding_id == fid)))

    @api.get("/findings", response_model=list[S.FindingOut])
    def list_findings(s: DB, project_id: str | None = None, status: str | None = None,
                      severity: str | None = None, assessment_id: str | None = None,
                      limit: int = Query(500, le=2000)) -> list[S.FindingOut]:
        q = select(Finding).order_by(Finding.created_at.desc()).limit(limit)
        for col, val in ((Finding.project_id, project_id), (Finding.status, status),
                         (Finding.severity, severity), (Finding.assessment_id, assessment_id)):
            if val:
                q = q.where(col == val)
        out = []
        for f in s.scalars(q):
            o = S.FindingOut.model_validate(f)
            o.evidence_ids = _evidence_ids(s, f.id)
            out.append(o)
        return out

    @api.get("/findings/{finding_id}", response_model=S.FindingDetail)
    def get_finding(finding_id: str, s: DB) -> S.FindingDetail:
        f = _get(s, Finding, finding_id)
        d = S.FindingDetail.model_validate(f)
        d.evidence_ids = _evidence_ids(s, f.id)
        d.evidence = [S.EvidenceOut.model_validate(e) for e in f.evidence]
        d.observations = [S.ObservationOut.model_validate(o) for o in s.scalars(
            select(Observation).where(Observation.id.in_(f.observation_ids)))]
        d.verifications = [S.VerificationOut.model_validate(v) for v in s.scalars(
            select(VerificationRecord).where(VerificationRecord.finding_id == f.id)
            .order_by(VerificationRecord.created_at))]
        return d

    @api.post("/findings/{finding_id}/verifications", response_model=S.VerificationOut,
              status_code=201)
    def verify_finding(finding_id: str, body: S.VerificationIn, s: DB) -> VerificationRecord:
        f = _get(s, Finding, finding_id)
        for ev in body.evidence_ids:
            _get(s, Evidence, ev)
        if body.result == "confirmed" and not (body.evidence_ids or _evidence_ids(s, f.id)):
            raise ValidationFailed("a finding cannot be confirmed without evidence")
        v = VerificationRecord(id=new_id("ver"), finding_id=f.id, **body.model_dump())
        s.add(v)
        if body.result in ("confirmed", "false_positive"):
            f.status = body.result
        f.updated_at = utcnow()
        s.commit()
        audit.record(s, body.actor, "finding.verified", f.id, result=body.result,
                     method=body.method)
        rt.bus.publish(s, kind="finding.verified", channel="finding", severity=f.severity,
                       assessment_id=f.assessment_id,
                       summary=f"{f.title}: verification {body.result}",
                       data=finding_event_data(f), evidence_ids=body.evidence_ids)
        return v

    @api.post("/findings/{finding_id}/status", response_model=S.FindingOut)
    def set_finding_status(finding_id: str, body: S.FindingStatusIn, s: DB) -> S.FindingOut:
        f = _get(s, Finding, finding_id)
        f.status, f.updated_at = body.status, utcnow()
        s.commit()
        audit.record(s, body.actor, "finding.status", f.id, status=body.status,
                     reason=body.reason)
        o = S.FindingOut.model_validate(f)
        o.evidence_ids = _evidence_ids(s, f.id)
        return o

    @api.get("/observations", response_model=list[S.ObservationOut])
    def list_observations(s: DB, assessment_id: str | None = None,
                          category: str | None = None, status: str | None = None,
                          limit: int = Query(1000, le=5000)) -> list[Observation]:
        q = select(Observation).order_by(Observation.created_at.desc()).limit(limit)
        for col, val in ((Observation.assessment_id, assessment_id),
                         (Observation.category, category), (Observation.status, status)):
            if val:
                q = q.where(col == val)
        return list(s.scalars(q))

    # ------------------------------------------------------------------ evidence

    @api.get("/evidence", response_model=list[S.EvidenceOut])
    def list_evidence(s: DB, project_id: str | None = None, assessment_id: str | None = None,
                      kind: str | None = None, limit: int = Query(500, le=5000)) -> list[Evidence]:
        q = select(Evidence).order_by(Evidence.captured_at.desc()).limit(limit)
        for col, val in ((Evidence.project_id, project_id),
                         (Evidence.assessment_id, assessment_id), (Evidence.kind, kind)):
            if val:
                q = q.where(col == val)
        return list(s.scalars(q))

    @api.get("/evidence/{evidence_id}", response_model=S.EvidenceOut)
    def get_evidence(evidence_id: str, s: DB) -> Evidence:
        return _get(s, Evidence, evidence_id)

    @api.get("/evidence/{evidence_id}/content")
    def evidence_content(evidence_id: str, s: DB) -> Response:
        e = _get(s, Evidence, evidence_id)
        data = rt.store.read(e)
        audit.record(s, "operator", "evidence.read", e.id)
        # Never served as an active type: target-controlled bytes must not render in the UI origin.
        return Response(content=data, media_type="application/octet-stream", headers={
            "Content-Disposition": f'attachment; filename="{e.id}"',
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "X-Evidence-Media-Type": e.media_type,
            "X-Evidence-SHA256": e.sha256})

    @api.post("/evidence/{evidence_id}/verify")
    def verify_evidence(evidence_id: str, s: DB) -> dict[str, Any]:
        e = _get(s, Evidence, evidence_id)
        result = rt.store.verify(e)
        audit.record(s, "operator", "evidence.verified", e.id, ok=result["ok"])
        return result

    # ------------------------------------------------------------------ WebRTC

    @api.post("/projects/{project_id}/webrtc/import")
    async def webrtc_import(project_id: str, s: DB,
                            file: Annotated[UploadFile, File()],
                            kind: Annotated[str, Form()] = "getstats",
                            endpoint_id: Annotated[str | None, Form()] = None,
                            label: Annotated[str | None, Form()] = None,
                            sdp_side: Annotated[str, Form()] = "local",
                            assessment_id: Annotated[str | None, Form()] = None
                            ) -> dict[str, Any]:
        _get(s, Project, project_id)
        if endpoint_id:
            _get(s, Endpoint, endpoint_id)
        content = await file.read(50 * 1024 * 1024 + 1)
        return await asyncio.to_thread(
            rt.import_webrtc, s, project_id=project_id, kind=kind, content=content,
            endpoint_id=endpoint_id or None, label=label or file.filename,
            sdp_side=sdp_side, assessment_id=assessment_id or None)

    @api.get("/webrtc/sessions", response_model=list[S.WebRTCSessionOut])
    def list_webrtc(s: DB, endpoint_id: str | None = None) -> list[WebRTCSession]:
        q = select(WebRTCSession).order_by(WebRTCSession.created_at.desc())
        if endpoint_id:
            q = q.where(WebRTCSession.endpoint_id == endpoint_id)
        return list(s.scalars(q))

    @api.get("/webrtc/sessions/{session_id}", response_model=S.WebRTCSessionDetail)
    def get_webrtc(session_id: str, s: DB) -> S.WebRTCSessionDetail:
        ws = _get(s, WebRTCSession, session_id)
        d = S.WebRTCSessionDetail.model_validate(ws)
        d.candidates = [S.IceCandidateOut.model_validate(c) for c in s.scalars(
            select(IceCandidate).where(IceCandidate.session_id == ws.id))]
        d.pairs = [S.CandidatePairOut.model_validate(p) for p in s.scalars(
            select(CandidatePair).where(CandidatePair.session_id == ws.id))]
        return d

    # ------------------------------------------------------------------ endpoints (devices)

    @api.post("/endpoints", response_model=S.EndpointOut, status_code=201)
    def create_endpoint(body: S.EndpointIn, s: DB) -> Endpoint:
        if not body.consent:
            raise ValidationFailed("the device owner's consent is required",
                                   hint="set consent=true only after the owner agreed")
        e = Endpoint(id=new_id("dev"), project_id=body.project_id, label=body.label,
                     os=body.os, consent_recorded_at=utcnow())
        s.add(e)
        s.commit()
        audit.record(s, "operator", "endpoint.registered", e.id, label=e.label)
        return e

    @api.get("/endpoints", response_model=list[S.EndpointOut])
    def list_endpoints(s: DB) -> list[Endpoint]:
        return list(s.scalars(select(Endpoint).order_by(Endpoint.created_at)))

    # ------------------------------------------------------------------ events

    @api.get("/events", response_model=list[S.EventOut])
    def list_events(s: DB, assessment_id: str | None = None, kind: str | None = None,
                    channel: str | None = None, endpoint_id: str | None = None,
                    q: str | None = None, before: datetime | None = None,
                    after: datetime | None = None,
                    limit: int = Query(200, le=2000)) -> list[dict[str, Any]]:
        stmt = select(Event).order_by(Event.ts.desc()).limit(limit)
        for col, val in ((Event.assessment_id, assessment_id), (Event.channel, channel),
                         (Event.endpoint_id, endpoint_id)):
            if val:
                stmt = stmt.where(col == val)
        if kind:
            stmt = stmt.where(Event.kind.startswith(kind))
        if q:
            stmt = stmt.where(Event.summary.contains(q))
        if before:
            stmt = stmt.where(Event.ts < before)
        if after:
            stmt = stmt.where(Event.ts > after)
        return [event_to_dict(e) for e in s.scalars(stmt)]

    def _origin_ok(origin: str | None) -> bool:
        # Browsers always send Origin on WebSocket handshakes; non-browser clients may omit it.
        return origin is None or origin in settings.cors_origins

    @app.websocket("/api/events/ws")
    async def events_ws(ws: WebSocket) -> None:
        if not _origin_ok(ws.headers.get("origin")):
            await ws.close(code=1008, reason="origin not allowed")
            return
        await ws.accept()
        sub = rt.bus.subscribe()
        try:
            await ws.send_json({"type": "hello", "version": __version__})
            while True:
                payload = await sub.next()
                msg: dict[str, Any] = {"type": "event", "event": payload}
                if sub.dropped:
                    msg["dropped"], sub.dropped = sub.dropped, 0
                if sub.overflowed:
                    msg["resync"] = True
                    sub.overflowed = False
                await ws.send_text(json.dumps(msg, default=str))
        except WebSocketDisconnect:
            pass
        finally:
            rt.bus.unsubscribe(sub)

    @api.get("/events/stream")
    async def events_sse(request: Request) -> StreamingResponse:
        if not _origin_ok(request.headers.get("origin")):
            raise SixError("origin not allowed")
        sub = rt.bus.subscribe()

        async def gen() -> AsyncIterator[str]:
            try:
                yield "event: hello\ndata: {}\n\n"
                while not await request.is_disconnected():
                    try:
                        payload = await asyncio.wait_for(sub.next(), timeout=15)
                    except TimeoutError:
                        yield ": keepalive\n\n"
                        continue
                    yield f"event: {payload['channel']}\ndata: {json.dumps(payload, default=str)}\n\n"
            finally:
                rt.bus.unsubscribe(sub)

        return StreamingResponse(gen(), media_type="text/event-stream")

    # ------------------------------------------------------------------ audit

    @api.get("/audit")
    def list_audit(s: DB, limit: int = Query(200, le=2000)) -> list[dict[str, Any]]:
        from strangerx.db.models import AuditLog
        return [{"seq": a.seq, "ts": a.ts, "actor": a.actor, "action": a.action,
                 "subject": a.subject, "details": a.details, "hash": a.hash}
                for a in s.scalars(select(AuditLog).order_by(AuditLog.seq.desc()).limit(limit))]

    @api.get("/audit/verify")
    def verify_audit(s: DB) -> dict[str, Any]:
        return audit.verify(s)

    app.include_router(api)
    app.include_router(ext_operator_router)
    app.include_router(ext_router)
    app.include_router(agents_router)
    app.include_router(captures_router)
    return app


def _writable(path: Any) -> bool:
    import os
    return os.access(path, os.W_OK)

