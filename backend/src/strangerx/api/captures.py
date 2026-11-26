"""Operator routes for packet capture: tools, interfaces, live capture, import, results."""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, File, Form, Query, Request, UploadFile
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select

from strangerx.api.deps import DB
from strangerx.capture import scopefilter
from strangerx.capture.service import CaptureService
from strangerx.core.errors import NotFound
from strangerx.db.models import Capture, CaptureFlow, Packet, Project
from strangerx.services import guard_for_project

router = APIRouter(prefix="/api", tags=["captures"])


def _svc(request: Request) -> CaptureService:
    return request.app.state.runtime.captures


class CaptureOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str | None
    endpoint_id: str | None
    source: str
    label: str | None
    interface: str | None
    capture_filter: str | None
    request: dict[str, Any]
    status: str
    analysis_status: str
    evidence_id: str | None
    file_info: dict[str, Any]
    packet_count: int | None
    byte_count: int | None
    summary: dict[str, Any]
    error: dict[str, Any] | None
    requested_by: str
    started_at: datetime
    stopped_at: datetime | None


class FlowOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    transport: str
    client: str
    client_port: int | None
    server: str
    server_port: int | None
    app_protocol: str
    attribution: str
    scope_host: str | None
    packets: int
    bytes: int
    first_ts: datetime
    last_ts: datetime
    meta: dict[str, Any]


class PacketOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    flow_id: str | None
    frame_no: int
    ts: datetime
    protocol: str
    src: str | None
    dst: str | None
    length: int
    info: dict[str, Any] | None


class LiveIn(BaseModel):
    project_id: str
    interface: str
    duration_s: int = Field(default=300, description="Stops automatically after this long")
    max_mb: int = Field(default=100, description="Stops when the file reaches this size")
    max_packets: int | None = None
    snaplen: int = Field(default=0, description="0 = whole packets")
    hosts: list[str] | None = Field(default=None, description="Subset of in-scope hosts; "
                                    "default: every exact in-scope host")
    include_dns: bool = Field(default=False, description="Also capture plaintext DNS (port 53) "
                              "of every application on the interface")
    include_stun: bool = Field(default=False, description="Also capture STUN/TURN messages of "
                               "every application on the interface")
    webrtc_session_id: str | None = Field(default=None, description="Add the remote/relay "
                                          "candidate addresses of this recorded session")
    label: str | None = Field(default=None, max_length=200)


@router.get("/captures/tools")
def capture_tools(request: Request, refresh: bool = False) -> dict[str, Any]:
    return _svc(request).tools(refresh=refresh).to_dict()


@router.get("/captures/interfaces")
async def capture_interfaces(request: Request) -> list[dict[str, Any]]:
    return await asyncio.to_thread(_svc(request).interfaces)


@router.get("/captures/interfaces/{name}/access")
async def capture_access(request: Request, name: str) -> dict[str, Any]:
    return await asyncio.to_thread(_svc(request).check_interface, name)


@router.get("/projects/{project_id}/capture-plan")
async def capture_plan(request: Request, project_id: str, s: DB,
                       include_dns: bool = False, include_stun: bool = False,
                       webrtc_session_id: str | None = None,
                       hosts: Annotated[list[str] | None, Query()] = None) -> dict[str, Any]:
    """Preview exactly which hosts/addresses and filter a capture would use (resolves DNS)."""
    if s.get(Project, project_id) is None:
        raise NotFound(f"project {project_id} not found")
    guard = guard_for_project(s, project_id)
    available = scopefilter.concrete_scope_hosts(s, project_id, guard)
    plan = await asyncio.to_thread(
        scopefilter.plan_capture, s, project_id, guard, hosts=hosts, include_dns=include_dns,
        include_stun=include_stun, webrtc_session_id=webrtc_session_id,
        resolver=_svc(request).resolver, strict=False)
    return {"available_hosts": available, **plan.to_dict()}


@router.post("/captures", response_model=CaptureOut, status_code=201)
async def start_capture(request: Request, body: LiveIn, s: DB) -> Capture:
    return await asyncio.to_thread(
        _svc(request).start_live, s, project_id=body.project_id, interface=body.interface,
        duration_s=body.duration_s, max_mb=body.max_mb, max_packets=body.max_packets,
        snaplen=body.snaplen, hosts=body.hosts, include_dns=body.include_dns,
        include_stun=body.include_stun, webrtc_session_id=body.webrtc_session_id,
        label=body.label, actor="operator")


@router.post("/captures/{capture_id}/stop", response_model=CaptureOut)
async def stop_capture(request: Request, capture_id: str, s: DB) -> Capture:
    return await asyncio.to_thread(_svc(request).stop, s, capture_id, "operator")


@router.post("/captures/import", response_model=CaptureOut, status_code=201)
async def import_capture(request: Request, s: DB, file: Annotated[UploadFile, File()],
                         project_id: Annotated[str, Form()],
                         endpoint_id: Annotated[str | None, Form()] = None,
                         label: Annotated[str | None, Form()] = None) -> Capture:
    svc = _svc(request)
    content = await file.read(svc.settings.capture_import_max_mb * 1024 * 1024 + 1)
    return await asyncio.to_thread(svc.import_file, s, project_id=project_id, content=content,
                                   filename=file.filename, endpoint_id=endpoint_id or None,
                                   label=label or None, actor="operator")


@router.post("/captures/{capture_id}/analyze", response_model=CaptureOut)
def reanalyze(request: Request, capture_id: str, s: DB) -> Capture:
    cap = s.get(Capture, capture_id)
    if cap is None:
        raise NotFound(f"capture {capture_id} not found")
    cap.analysis_status = "pending"
    s.commit()
    _svc(request).schedule_analysis(capture_id)
    return cap


@router.get("/captures", response_model=list[CaptureOut])
def list_captures(s: DB, project_id: str | None = None, limit: int = 100) -> list[Capture]:
    q = select(Capture).order_by(Capture.started_at.desc()).limit(min(limit, 500))
    if project_id:
        q = q.where(Capture.project_id == project_id)
    return list(s.scalars(q))


@router.get("/captures/{capture_id}", response_model=CaptureOut)
def get_capture(capture_id: str, s: DB) -> Capture:
    cap = s.get(Capture, capture_id)
    if cap is None:
        raise NotFound(f"capture {capture_id} not found")
    return cap


@router.get("/captures/{capture_id}/flows", response_model=list[FlowOut])
def capture_flows(capture_id: str, s: DB, attribution: str | None = None,
                  protocol: str | None = None) -> list[CaptureFlow]:
    q = select(CaptureFlow).where(CaptureFlow.capture_id == capture_id) \
        .order_by(CaptureFlow.first_ts)
    if attribution:
        q = q.where(CaptureFlow.attribution == attribution)
    if protocol:
        q = q.where(CaptureFlow.app_protocol == protocol)
    return list(s.scalars(q))


@router.get("/captures/{capture_id}/packets")
def capture_packets(capture_id: str, s: DB, flow_id: str | None = None,
                    protocol: str | None = None, offset: int = 0,
                    limit: Annotated[int, Query(le=1000)] = 200) -> dict[str, Any]:
    q = select(Packet).where(Packet.capture_id == capture_id)
    if flow_id:
        q = q.where(Packet.flow_id == flow_id)
    if protocol:
        q = q.where(Packet.protocol == protocol)
    total = s.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = s.scalars(q.order_by(Packet.frame_no).offset(max(0, offset)).limit(limit))
    return {"total": total, "offset": offset,
            "items": [PacketOut.model_validate(r).model_dump(mode="json") for r in rows]}
