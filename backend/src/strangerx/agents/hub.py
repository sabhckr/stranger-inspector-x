"""Connected-agent registry, enrollment, authentication, job dispatch and result handling.

Connections live on the gateway's event loop; dashboard API handlers run in worker threads, so
every cross-thread hand-off goes through ``loop.call_soon_threadsafe``.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import select
from sqlalchemy.orm import Session

from strangerx.agents import analysis
from strangerx.agents.ops import OPS
from strangerx.agents.protocol import auth_message, key_fingerprint
from strangerx.agents.tls import TlsIdentity
from strangerx.core import audit
from strangerx.core.errors import SixError
from strangerx.core.ids import new_id, utcnow
from strangerx.core.redact import redact_mapping
from strangerx.db.models import Agent, AgentJob, Endpoint, EnrollmentCode
from strangerx.db.session import Database
from strangerx.events.bus import EventBus
from strangerx.evidence.store import EvidenceStore
from strangerx.findings import engine

ENROLLMENT_TTL = timedelta(minutes=10)
JOB_TTL = timedelta(minutes=10)
CLOSE = object()  # sentinel put on a connection queue to close it
_FAIL_WINDOW, _FAIL_LIMIT = 600.0, 10


class AgentAuthError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code, self.message = code, message


def hash_code(code: str) -> str:
    return hashlib.sha256(code.strip().upper().encode()).hexdigest()


def new_code() -> str:
    raw = base64.b32encode(secrets.token_bytes(15)).decode().rstrip("=")  # 120 bits
    return "-".join(raw[i:i + 4] for i in range(0, len(raw), 4))


def enrollment_string(url: str, fingerprint: str, code: str) -> str:
    blob = json.dumps({"u": url, "f": fingerprint, "c": code}, separators=(",", ":")).encode()
    return "SIX1-" + base64.urlsafe_b64encode(blob).decode().rstrip("=")


@dataclass(eq=False)
class Conn:
    agent_id: str
    endpoint_id: str
    project_id: str | None
    observed_ip: str | None
    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue[Any] = field(default_factory=asyncio.Queue)
    connected_at: float = field(default_factory=time.time)

    def send(self, msg: Any) -> None:
        self.loop.call_soon_threadsafe(self.queue.put_nowait, msg)


@dataclass
class Upload:
    """A file an agent is streaming for one job (chunks arrive before the result)."""

    agent_id: str
    path: Any
    limit: int
    size: int = 0
    next_seq: int = 0
    complete: bool = False
    error: str | None = None


@dataclass
class AgentHub:
    db: Database
    store: EvidenceStore
    bus: EventBus
    tls: TlsIdentity | None = None
    gateway_urls: list[str] = field(default_factory=list)
    _conns: dict[str, Conn] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _failures: dict[str, list[float]] = field(default_factory=dict)
    captures: Any = None  # CaptureService, set by the runtime (agent capture uploads)
    _uploads: dict[str, Upload] = field(default_factory=dict)

    # ------------------------------------------------------------------ registry
    def is_connected(self, agent_id: str) -> bool:
        return agent_id in self._conns

    def connected_count(self) -> int:
        return len(self._conns)

    def connection(self, agent_id: str) -> Conn | None:
        return self._conns.get(agent_id)

    def register(self, conn: Conn) -> None:
        with self._lock:
            old = self._conns.get(conn.agent_id)
            self._conns[conn.agent_id] = conn
        if old is not None:
            old.send({"type": "error", "code": "superseded",
                      "message": "a newer connection for this agent was opened"})
            old.send(CLOSE)

    def unregister(self, conn: Conn) -> bool:
        with self._lock:
            if self._conns.get(conn.agent_id) is conn:
                del self._conns[conn.agent_id]
                return True
        return False

    def disconnect(self, agent_id: str, code: str, message: str) -> None:
        conn = self._conns.get(agent_id)
        if conn is not None:
            conn.send({"type": "error", "code": code, "message": message})
            conn.send(CLOSE)

    # ------------------------------------------------------------------ authentication
    def _rate_limited(self, ip: str | None) -> bool:
        now = time.time()
        hits = [t for t in self._failures.get(ip or "?", []) if now - t < _FAIL_WINDOW]
        self._failures[ip or "?"] = hits
        return len(hits) >= _FAIL_LIMIT

    def _fail(self, ip: str | None, code: str, message: str) -> AgentAuthError:
        self._failures.setdefault(ip or "?", []).append(time.time())
        return AgentAuthError(code, message)

    def _verify(self, public_key_b64: str, signature_b64: str, msg: bytes) -> bool:
        try:
            Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64)).verify(
                base64.b64decode(signature_b64), msg)
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False

    def _cert_fp(self) -> str:
        if self.tls is None:
            raise AgentAuthError("gateway_unconfigured", "the agent gateway has no TLS identity")
        return self.tls.fingerprint

    def enroll(self, msg: dict[str, Any], nonce: str, ip: str | None) -> Agent:
        if self._rate_limited(ip):
            raise AgentAuthError("rate_limited", "too many failed attempts; wait 10 minutes")
        code, pub, sig = str(msg.get("code", "")), str(msg.get("public_key", "")), \
            str(msg.get("signature", ""))
        consent = msg.get("consent") or {}
        if not (isinstance(consent, dict) and consent.get("accepted") is True
                and consent.get("statement")):
            raise AgentAuthError("consent_required",
                                 "the device owner must accept the consent statement on the device")
        if not self._verify(pub, sig, auth_message("enroll", nonce, "", self._cert_fp())):
            raise self._fail(ip, "bad_signature", "enrollment signature did not verify")
        with self.db.session() as s:
            row = s.scalars(select(EnrollmentCode).where(
                EnrollmentCode.code_hash == hash_code(code))).first()
            now = utcnow()
            if row is None:
                raise self._fail(ip, "invalid_code", "unknown enrollment code")
            if row.used_at or row.cancelled_at:
                raise self._fail(ip, "code_used", "this enrollment code was already used or cancelled")
            if row.expires_at < now:
                raise self._fail(ip, "code_expired", "this enrollment code has expired")
            device = msg.get("device") or {}
            ep = s.get(Endpoint, row.endpoint_id) if row.endpoint_id else None
            if ep is None:
                ep = Endpoint(id=new_id("dev"), project_id=row.project_id,
                              label=row.endpoint_label, os=None)
                s.add(ep)
                s.flush()
            ep.consent_recorded_at = now
            # One active agent per device: an older pairing is retired.
            for old in s.scalars(select(Agent).where(Agent.endpoint_id == ep.id,
                                                     Agent.status == "paired")):
                old.status, old.revoked_at = "replaced", now
                self.disconnect(old.id, "replaced", "this device was paired again")
            agent = Agent(id=new_id("agt"), endpoint_id=ep.id, project_id=row.project_id,
                          fingerprint=key_fingerprint(pub), public_key=pub, status="paired",
                          hostname=str(device.get("hostname", ""))[:255] or None,
                          platform=str(device.get("platform", ""))[:100] or None,
                          os_version=str(device.get("os_version", ""))[:200] or None,
                          agent_version=str(device.get("agent_version", ""))[:40] or None,
                          capabilities=_caps(msg.get("capabilities")),
                          consent={"statement": str(consent.get("statement"))[:2000],
                                   "accepted_at": str(consent.get("accepted_at", ""))[:40]},
                          last_ip=ip, last_seen_at=now)
            s.add(agent)
            s.flush()
            row.used_at, row.agent_id, row.endpoint_id = now, agent.id, ep.id
            s.commit()
            audit.record(s, f"agent:{agent.id}", "agent.enrolled", agent.id, endpoint_id=ep.id,
                         ip=ip, capabilities=agent.capabilities)
            self.bus.publish(s, kind="agent.enrolled", endpoint_id=ep.id,
                             summary=f"Agent paired for {ep.label}",
                             data={"agent_id": agent.id, "capabilities": agent.capabilities})
            s.expunge(agent)
            return agent

    def authenticate(self, msg: dict[str, Any], nonce: str, ip: str | None) -> Agent:
        if self._rate_limited(ip):
            raise AgentAuthError("rate_limited", "too many failed attempts; wait 10 minutes")
        agent_id = str(msg.get("agent_id", ""))
        with self.db.session() as s:
            agent = s.get(Agent, agent_id)
            if agent is None or not agent.public_key:
                raise self._fail(ip, "unknown_agent", "unknown agent; enroll again")
            if agent.status != "paired":
                raise AgentAuthError("revoked", f"this agent was {agent.status} on the controller")
            if not self._verify(agent.public_key, str(msg.get("signature", "")),
                                auth_message("auth", nonce, agent_id, self._cert_fp())):
                raise self._fail(ip, "bad_signature", "authentication signature did not verify")
            device = msg.get("device") or {}
            agent.capabilities = _caps(msg.get("capabilities"))
            agent.agent_version = str(device.get("agent_version", agent.agent_version or ""))[:40]
            agent.os_version = str(device.get("os_version", agent.os_version or ""))[:200]
            agent.last_ip, agent.last_seen_at = ip, utcnow()
            s.commit()
            s.expunge(agent)
            return agent

    # ------------------------------------------------------------------ lifecycle events
    def on_connected(self, conn: Conn) -> None:
        with self.db.session() as s:
            ep = s.get(Endpoint, conn.endpoint_id)
            audit.record(s, f"agent:{conn.agent_id}", "agent.connected", conn.agent_id,
                         ip=conn.observed_ip)
            self.bus.publish(s, kind="agent.connected", endpoint_id=conn.endpoint_id,
                             summary=f"Agent for {ep.label if ep else '?'} connected",
                             data={"agent_id": conn.agent_id})
            self.send_pending(s, conn.agent_id)

    def on_disconnected(self, conn: Conn, reason: str) -> None:
        self._drop_uploads(conn.agent_id)
        with self.db.session() as s:
            a = s.get(Agent, conn.agent_id)
            if a is not None:
                a.last_seen_at = utcnow()
                s.commit()
            ep = s.get(Endpoint, conn.endpoint_id)
            self.bus.publish(s, kind="agent.disconnected", endpoint_id=conn.endpoint_id,
                             summary=f"Agent for {ep.label if ep else '?'} disconnected ({reason})",
                             severity="low", data={"agent_id": conn.agent_id, "reason": reason})

    def touch(self, agent_id: str) -> None:
        with self.db.session() as s:
            a = s.get(Agent, agent_id)
            if a is not None:
                a.last_seen_at = utcnow()
                s.commit()

    # ------------------------------------------------------------------ jobs
    def create_job(self, s: Session, agent: Agent, op: str, params: dict[str, Any],
                   actor: str = "operator") -> AgentJob:
        now = utcnow()
        job = AgentJob(id=new_id("job"), agent_id=agent.id, endpoint_id=agent.endpoint_id,
                       project_id=agent.project_id, op=op, params=params, status="queued",
                       requested_by=actor, created_at=now, expires_at=now + JOB_TTL)
        s.add(job)
        s.commit()
        audit.record(s, actor, "agent.job_requested", job.id, agent_id=agent.id, op=op,
                     params=params)
        self._dispatch(s, job)
        return job

    def _dispatch(self, s: Session, job: AgentJob) -> None:
        conn = self._conns.get(job.agent_id)
        if conn is None:
            return
        conn.send({"type": "task", "id": job.id, "op": job.op, "params": job.params,
                   "context": {"observed_ip": conn.observed_ip}})
        if job.status == "queued":
            job.status, job.sent_at = "sent", utcnow()
            s.commit()

    def send_pending(self, s: Session, agent_id: str) -> None:
        now = utcnow()
        for job in s.scalars(select(AgentJob).where(
                AgentJob.agent_id == agent_id, AgentJob.status.in_(("queued", "sent")))
                .order_by(AgentJob.created_at)):
            if job.expires_at < now:
                job.status, job.finished_at = "expired", now
                job.error = {"code": "expired", "message": "the agent was not connected in time"}
                s.commit()
                continue
            self._dispatch(s, job)  # re-sending a 'sent' job is safe: every op is read-only

    # ------------------------------------------------------------------ file uploads (captures)
    def handle_chunk(self, conn: Conn, msg: dict[str, Any]) -> None:
        job_id, seq = str(msg.get("id", "")), msg.get("seq")
        with self._lock:
            up = self._uploads.get(job_id)
        if up is None:
            with self.db.session() as s:
                job = s.get(AgentJob, job_id)
                if job is None or job.agent_id != conn.agent_id or job.status != "sent" or \
                        job.op != "capture.packets" or self.captures is None:
                    return  # unsolicited upload: ignore
                limit = (int(job.params.get("max_kb", 0)) + 64) * 1024
            path = self.captures.work / f"agent-{job_id}.part"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.close(fd)
            up = Upload(conn.agent_id, path, limit)
            with self._lock:
                self._uploads[job_id] = up
        if up.agent_id != conn.agent_id or up.error or up.complete:
            return
        try:
            data = base64.b64decode(str(msg.get("data", "")), validate=True)
        except ValueError:
            up.error = "chunk is not valid base64"
            return
        if seq != up.next_seq:
            up.error = f"chunk {seq} out of order (expected {up.next_seq})"
            return
        if up.size + len(data) > up.limit:
            up.error = "upload exceeds the job's size limit"
            return
        with open(up.path, "ab") as fh:
            fh.write(data)
        up.size += len(data)
        up.next_seq += 1
        up.complete = bool(msg.get("last"))

    def _take_upload(self, job_id: str) -> Upload | None:
        with self._lock:
            return self._uploads.pop(job_id, None)

    def _drop_uploads(self, agent_id: str) -> None:
        with self._lock:
            mine = [k for k, u in self._uploads.items() if u.agent_id == agent_id]
            ups = [self._uploads.pop(k) for k in mine]
        for u in ups:
            u.path.unlink(missing_ok=True)

    def _finish_capture_upload(self, s: Session, job: AgentJob, data: dict[str, Any]) -> str:
        """Verify the streamed file against the result and hand it to the capture pipeline."""
        up = self._take_upload(job.id)
        meta = data.get("file") or {}
        try:
            if up is None or not up.complete:
                raise ValueError(up.error if up and up.error else "no complete file was uploaded")
            if up.error:
                raise ValueError(up.error)
            digest = hashlib.sha256(up.path.read_bytes()).hexdigest()
            if digest != meta.get("sha256") or up.size != meta.get("size"):
                raise ValueError("uploaded file does not match the size/SHA-256 the agent reported")
            cap = self.captures.ingest_agent_capture(s, job, up.path, data)
            return str(cap.id)
        finally:
            if up is not None:
                up.path.unlink(missing_ok=True)

    def handle_result(self, conn: Conn, msg: dict[str, Any]) -> None:
        job_id = str(msg.get("id", ""))
        with self.db.session() as s:
            job = s.get(AgentJob, job_id)
            if job is None or job.agent_id != conn.agent_id or job.status not in ("queued", "sent"):
                return  # unknown, foreign or already-finished job: ignore (late duplicate)
            ep = s.get(Endpoint, job.endpoint_id)
            label = ep.label if ep else job.endpoint_id
            now = utcnow()
            if not msg.get("ok"):
                if (up := self._take_upload(job.id)) is not None:
                    up.path.unlink(missing_ok=True)
                err = msg.get("error") or {}
                job.status, job.finished_at = "failed", now
                job.error = {"code": str(err.get("code", "error"))[:60],
                             "message": str(err.get("message", ""))[:1000]}
                s.commit()
                self.bus.publish(s, kind="agent.job.failed", endpoint_id=job.endpoint_id,
                                 severity="low",
                                 summary=f"{OPS[job.op].title if job.op in OPS else job.op} failed "
                                         f"on {label}: {job.error['message'][:200]}",
                                 data={"job_id": job.id, "op": job.op, "error": job.error})
                return
            data = msg.get("data")
            if not isinstance(data, dict):
                data = {}
            if job.op == "net.public_ip":
                data.setdefault("observations", []).insert(0, {
                    "source": "controller", "ip": conn.observed_ip,
                    "note": "address the controller saw this agent connect from; it is the public "
                            "address only when the controller is reached over the internet"})
            if job.op == "capture.packets":
                try:
                    data["capture_id"] = self._finish_capture_upload(s, job, data)
                except (ValueError, OSError, SixError) as exc:
                    s.rollback()
                    job = s.get(AgentJob, job_id)
                    assert job is not None
                    job.status, job.finished_at = "failed", now
                    job.error = {"code": "upload_rejected", "message": str(exc)[:500]}
                    s.commit()
                    self.bus.publish(s, kind="agent.job.failed", endpoint_id=job.endpoint_id,
                                     severity="medium",
                                     summary=f"Packet capture from {label} rejected: {exc}",
                                     data={"job_id": job.id, "op": job.op, "error": job.error})
                    return
            data = redact_mapping(data)
            blob = json.dumps({"job_id": job.id, "agent_id": job.agent_id, "op": job.op,
                               "params": job.params, "data": data}, default=str,
                              separators=(",", ":")).encode()
            ev = self.store.put(s, blob, media_type="application/json", kind="agent_result",
                                source=f"agent:{job.agent_id}",
                                description=f"{job.op} from {label}", encrypted=True,
                                project_id=job.project_id, endpoint_id=job.endpoint_id)
            job.status, job.finished_at, job.result, job.evidence_id = "done", now, data, ev.id
            s.commit()
            obs = analysis.analyze(s, job, data, ev.id, label)
            res = None
            if job.project_id:
                res = engine.process(s, self.bus, project_id=job.project_id, assessment_id=None,
                                     observations=obs, endpoint_id=job.endpoint_id)
            s.commit()
            self.bus.publish(s, kind="agent.job.done", endpoint_id=job.endpoint_id,
                             summary=f"{OPS[job.op].title} collected from {label}",
                             data={"job_id": job.id, "op": job.op,
                                   "new_findings": len(res.new_findings) if res else 0},
                             evidence_ids=[ev.id])


def _caps(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return sorted({str(v) for v in value if str(v) in OPS})
