"""Operator routes for endpoint agents (loopback dashboard API, CSRF-protected like the rest)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from strangerx.agents.analysis import diagnostics_view
from strangerx.agents.hub import ENROLLMENT_TTL, AgentHub, enrollment_string, hash_code, new_code
from strangerx.agents.ops import OPS, catalogue, validate_params
from strangerx.api.deps import DB
from strangerx.core import audit
from strangerx.core.errors import Conflict, NotFound, ValidationFailed
from strangerx.core.ids import new_id, utcnow
from strangerx.db.models import Agent, AgentJob, Endpoint, EnrollmentCode, Project
from strangerx.services import guard_for_project

router = APIRouter(prefix="/api", tags=["agents"])


class EnrollmentIn(BaseModel):
    project_id: str
    endpoint_id: str | None = Field(default=None, description="Pair an already registered device")
    label: str | None = Field(default=None, max_length=100,
                              description="Label for a new device (when endpoint_id is not given)")


class EnrollmentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str | None
    endpoint_id: str | None
    endpoint_label: str
    expires_at: datetime
    used_at: datetime | None
    cancelled_at: datetime | None
    created_at: datetime


class EnrollmentCreated(EnrollmentOut):
    code: str = Field(description="Shown once")
    enrollment_string: str = Field(description="Shown once; contains the code, URL and pin")
    gateway_url: str
    gateway_urls: list[str]
    fingerprint: str
    command: str


class AgentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    endpoint_id: str
    project_id: str | None
    status: str
    fingerprint: str
    hostname: str | None
    platform: str | None
    os_version: str | None
    agent_version: str | None
    capabilities: list[str]
    consent: dict[str, Any]
    last_ip: str | None
    last_seen_at: datetime | None
    paired_at: datetime
    revoked_at: datetime | None
    connected: bool = False
    endpoint_label: str | None = None


class JobIn(BaseModel):
    op: str
    params: dict[str, Any] = Field(default_factory=dict)


class JobOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    agent_id: str
    endpoint_id: str
    op: str
    params: dict[str, Any]
    status: str
    requested_by: str
    created_at: datetime
    sent_at: datetime | None
    finished_at: datetime | None
    expires_at: datetime
    result: dict[str, Any] | None
    error: dict[str, Any] | None
    evidence_id: str | None


def _hub(request: Request) -> AgentHub:
    return request.app.state.runtime.agents


def _agent_out(hub: AgentHub, s: Any, a: Agent) -> AgentOut:
    o = AgentOut.model_validate(a)
    o.connected = hub.is_connected(a.id) and a.status == "paired"
    ep = s.get(Endpoint, a.endpoint_id)
    o.endpoint_label = ep.label if ep else None
    return o


@router.get("/agents/gateway")
def gateway_info(request: Request) -> dict[str, Any]:
    hub = _hub(request)
    return {"running": bool(hub.gateway_urls), "urls": hub.gateway_urls,
            "fingerprint": hub.tls.fingerprint if hub.tls else None,
            "connected_agents": hub.connected_count()}


@router.get("/agents/ops")
def list_ops() -> list[dict[str, Any]]:
    return catalogue()


@router.post("/agents/enrollments", response_model=EnrollmentCreated, status_code=201)
def create_enrollment(body: EnrollmentIn, s: DB, request: Request) -> EnrollmentCreated:
    hub = _hub(request)
    if not hub.gateway_urls or hub.tls is None:
        raise Conflict("the agent gateway is not running",
                       hint="start the controller with `strangerx serve` (gateway enabled) and, for "
                            "other devices, `--agent-host 0.0.0.0`")
    if s.get(Project, body.project_id) is None:
        raise NotFound(f"project {body.project_id} not found")
    if body.endpoint_id:
        ep = s.get(Endpoint, body.endpoint_id)
        if ep is None:
            raise NotFound(f"device {body.endpoint_id} not found")
        label = ep.label
    elif body.label and body.label.strip():
        label = body.label.strip()
    else:
        raise ValidationFailed("give endpoint_id (existing device) or label (new device)")
    code = new_code()
    now = utcnow()
    row = EnrollmentCode(id=new_id("enr"), code_hash=hash_code(code), endpoint_label=label,
                         project_id=body.project_id, endpoint_id=body.endpoint_id,
                         expires_at=now + ENROLLMENT_TTL, created_at=now)
    s.add(row)
    s.commit()
    audit.record(s, "operator", "agent.enrollment_created", row.id, endpoint_label=label,
                 expires_at=row.expires_at.isoformat())
    url = hub.gateway_urls[0]
    es = enrollment_string(url, hub.tls.fingerprint, code)
    return EnrollmentCreated(**EnrollmentOut.model_validate(row).model_dump(), code=code,
                             enrollment_string=es, gateway_url=url, gateway_urls=hub.gateway_urls,
                             fingerprint=hub.tls.fingerprint,
                             command=f"six-agent enroll '{es}'")


@router.get("/agents/enrollments", response_model=list[EnrollmentOut])
def list_enrollments(s: DB, project_id: str | None = None) -> list[EnrollmentCode]:
    q = select(EnrollmentCode).where(EnrollmentCode.used_at.is_(None),
                                     EnrollmentCode.cancelled_at.is_(None),
                                     EnrollmentCode.expires_at > utcnow())
    if project_id:
        q = q.where(EnrollmentCode.project_id == project_id)
    return list(s.scalars(q.order_by(EnrollmentCode.created_at.desc())))


@router.post("/agents/enrollments/{enrollment_id}/cancel", response_model=EnrollmentOut)
def cancel_enrollment(enrollment_id: str, s: DB) -> EnrollmentCode:
    row = s.get(EnrollmentCode, enrollment_id)
    if row is None:
        raise NotFound(f"enrollment {enrollment_id} not found")
    if row.used_at is None and row.cancelled_at is None:
        row.cancelled_at = utcnow()
        s.commit()
        audit.record(s, "operator", "agent.enrollment_cancelled", row.id)
    return row


@router.get("/agents", response_model=list[AgentOut])
def list_agents(s: DB, request: Request, project_id: str | None = None) -> list[AgentOut]:
    q = select(Agent).order_by(Agent.paired_at.desc())
    if project_id:
        q = q.where(Agent.project_id == project_id)
    hub = _hub(request)
    return [_agent_out(hub, s, a) for a in s.scalars(q)]


@router.get("/agents/{agent_id}", response_model=AgentOut)
def get_agent(agent_id: str, s: DB, request: Request) -> AgentOut:
    a = s.get(Agent, agent_id)
    if a is None:
        raise NotFound(f"agent {agent_id} not found")
    return _agent_out(_hub(request), s, a)


@router.post("/agents/{agent_id}/revoke", response_model=AgentOut)
def revoke_agent(agent_id: str, s: DB, request: Request) -> AgentOut:
    a = s.get(Agent, agent_id)
    if a is None:
        raise NotFound(f"agent {agent_id} not found")
    hub = _hub(request)
    if a.status == "paired":
        a.status, a.revoked_at = "revoked", utcnow()
        for job in s.scalars(select(AgentJob).where(AgentJob.agent_id == a.id,
                                                    AgentJob.status.in_(("queued", "sent")))):
            job.status, job.finished_at = "cancelled", utcnow()
            job.error = {"code": "revoked", "message": "the agent was revoked"}
        s.commit()
        audit.record(s, "operator", "agent.revoked", a.id, endpoint_id=a.endpoint_id)
        hub.disconnect(a.id, "revoked", "this agent was revoked by the operator")
        request.app.state.runtime.bus.publish(
            s, kind="agent.revoked", endpoint_id=a.endpoint_id, severity="low",
            summary="Agent revoked", data={"agent_id": a.id})
    return _agent_out(hub, s, a)


@router.post("/agents/{agent_id}/jobs", response_model=JobOut, status_code=201)
def create_job(agent_id: str, body: JobIn, s: DB, request: Request) -> AgentJob:
    a = s.get(Agent, agent_id)
    if a is None:
        raise NotFound(f"agent {agent_id} not found")
    if a.status != "paired":
        raise Conflict(f"agent is {a.status}", hint="pair the device again")
    if body.op not in OPS:
        raise ValidationFailed(f"unknown operation {body.op!r}", hint=f"one of {', '.join(OPS)}")
    if body.op not in (a.capabilities or []):
        raise ValidationFailed(f"{body.op} is disabled on this device",
                               hint="the device owner enables operations with "
                                    "`six-agent config --enable …` on the device")
    if not a.project_id:
        raise Conflict("agent is not attached to a project")
    params = validate_params(body.op, body.params, guard_for_project(s, a.project_id))
    return _hub(request).create_job(s, a, body.op, params)


@router.get("/agents/{agent_id}/jobs", response_model=list[JobOut])
def list_jobs(agent_id: str, s: DB, limit: int = Query(50, le=500)) -> list[AgentJob]:
    return list(s.scalars(select(AgentJob).where(AgentJob.agent_id == agent_id)
                          .order_by(AgentJob.created_at.desc()).limit(limit)))


@router.get("/endpoints/{endpoint_id}/diagnostics")
def endpoint_diagnostics(endpoint_id: str, s: DB) -> dict[str, Any]:
    if s.get(Endpoint, endpoint_id) is None:
        raise NotFound(f"device {endpoint_id} not found")
    return diagnostics_view(s, endpoint_id)
