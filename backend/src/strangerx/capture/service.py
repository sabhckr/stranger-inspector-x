"""Capture lifecycle: live capture with dumpcap, PCAP/PCAPNG import, analysis, recovery.

* Live capture runs ``dumpcap`` with a fixed argument vector: an interface from dumpcap's own
  list, a filter built by :mod:`strangerx.capture.scopefilter`, and hard stop conditions
  (duration, file size, optional packet count). It can be stopped at any time.
* The finished file is validated, hashed and stored once as immutable, encrypted evidence; the
  plaintext working copy is deleted. Analysis always reads the evidence copy.
* A controller restart turns orphaned captures into ``interrupted`` ones and still ingests the
  partial file, so nothing that was captured is silently dropped.
"""

from __future__ import annotations

import logging
import os
import re
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from strangerx.capture import pcapfile, scopefilter, tools
from strangerx.capture.analysis import Analyzer, CandRef, Context, Flow, to_dt
from strangerx.capture.dissect import DissectResult, dissect
from strangerx.capture.tools import Tools
from strangerx.core import audit
from strangerx.core.errors import (
    CapturePermissionDenied,
    CaptureUnavailable,
    Conflict,
    NotFound,
    SixError,
    ValidationFailed,
)
from strangerx.core.ids import new_id, utcnow
from strangerx.core.scope import ScopeGuard
from strangerx.core.settings import Settings
from strangerx.db.models import (
    AgentJob,
    CandidatePair,
    Capture,
    CaptureFlow,
    Endpoint,
    Evidence,
    IceCandidate,
    Packet,
    Project,
    WebRTCSession,
)
from strangerx.db.session import Database
from strangerx.events.bus import EventBus
from strangerx.evidence.store import EvidenceStore
from strangerx.findings import engine

MEDIA_TYPES = {"pcap": "application/vnd.tcpdump.pcap", "pcapng": "application/x-pcapng"}
ACTIVE = ("starting", "running", "stopping")
MAX_CONCURRENT_LIVE = 4
log = logging.getLogger("strangerx.capture")
_PACKETS = re.compile(rb"Packets(?: captured)?: (\d+)")


@dataclass
class LiveCapture:
    capture_id: str
    proc: subprocess.Popen[bytes]
    path: Path
    started: float
    project_id: str
    label: str
    endpoint_id: str | None
    packets: int = 0
    stderr: bytearray = field(default_factory=bytearray)
    stop_reason: str | None = None
    done: threading.Event = field(default_factory=threading.Event)


class CaptureService:
    def __init__(self, settings: Settings, db: Database, store: EvidenceStore,
                 bus: EventBus) -> None:
        self.settings, self.db, self.store, self.bus = settings, db, store, bus
        self.work = settings.data_dir / "captures"
        self.work.mkdir(parents=True, exist_ok=True)
        os.chmod(self.work, 0o700)
        self.live: dict[str, LiveCapture] = {}
        self._lock = threading.Lock()
        self.pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="six-capture")
        self._tools: Tools | None = None
        self._tools_at = 0.0
        # Injectable for tests (e.g. a named pipe standing in for an interface).
        self.interfaces_fn: Callable[[str], list[dict[str, Any]]] = tools.list_interfaces
        self.access_fn: Callable[[str, str], dict[str, Any]] = tools.check_access
        self.resolver: scopefilter.Resolver = scopefilter.system_resolver

    # ------------------------------------------------------------------ tools
    def tools(self, refresh: bool = False) -> Tools:
        if refresh or self._tools is None or time.monotonic() - self._tools_at > 60:
            self._tools = tools.detect(self.settings)
            self._tools_at = time.monotonic()
        return self._tools

    def interfaces(self) -> list[dict[str, Any]]:
        return self.interfaces_fn(self.tools().require_dumpcap())

    def check_interface(self, name: str) -> dict[str, Any]:
        dumpcap = self.tools().require_dumpcap()
        if name not in {i["name"] for i in self.interfaces()}:
            raise ValidationFailed(f"unknown capture interface {name!r}",
                                   hint="choose one from GET /api/captures/interfaces")
        return self.access_fn(dumpcap, name)

    # ------------------------------------------------------------------ live capture
    def start_live(self, s: Session, *, project_id: str, interface: str, duration_s: int,
                   max_mb: int, max_packets: int | None, snaplen: int, hosts: list[str] | None,
                   include_dns: bool, include_stun: bool, webrtc_session_id: str | None,
                   label: str | None, actor: str) -> Capture:
        from strangerx.services import guard_for_project

        if s.get(Project, project_id) is None:
            raise NotFound(f"project {project_id} not found")
        dumpcap = self.tools().require_dumpcap()
        if not 1 <= duration_s <= self.settings.capture_max_duration_s:
            raise ValidationFailed(f"duration must be 1-{self.settings.capture_max_duration_s} s")
        if not 1 <= max_mb <= self.settings.capture_max_mb:
            raise ValidationFailed(f"size limit must be 1-{self.settings.capture_max_mb} MB")
        if max_packets is not None and not 1 <= max_packets <= 10_000_000:
            raise ValidationFailed("packet limit must be 1-10,000,000")
        if not (snaplen == 0 or 64 <= snaplen <= 262144):
            raise ValidationFailed("snaplen must be 0 (full packets) or 64-262144 bytes")
        with self._lock:
            if len(self.live) >= MAX_CONCURRENT_LIVE:
                raise Conflict(f"{MAX_CONCURRENT_LIVE} captures are already running",
                               hint="stop one first")
        if interface not in {i["name"] for i in self.interfaces()}:
            raise ValidationFailed(f"unknown capture interface {interface!r}",
                                   hint="choose one from GET /api/captures/interfaces")
        guard = guard_for_project(s, project_id)
        plan = scopefilter.plan_capture(s, project_id, guard, hosts=hosts,
                                        include_dns=include_dns, include_stun=include_stun,
                                        webrtc_session_id=webrtc_session_id,
                                        resolver=self.resolver)
        access = self.access_fn(dumpcap, interface)
        if not access.get("ok"):
            cls = CapturePermissionDenied if access.get("code") == CapturePermissionDenied.code \
                else CaptureUnavailable
            audit.record(s, actor, "capture.refused", None, interface=interface,
                         reason=access.get("message"))
            raise cls(f"cannot capture on {interface}: {access.get('message')}",
                      hint=access.get("hint"), tool_output=access.get("tool_output"))
        cap = Capture(id=new_id("cap"), project_id=project_id, source="live",
                      label=(label or f"{interface} capture")[:200], interface=interface,
                      capture_filter=plan.bpf, status="starting", analysis_status="pending",
                      requested_by=actor,
                      request={**plan.to_dict(), "limits": {
                          "duration_s": duration_s, "max_mb": max_mb, "max_packets": max_packets,
                          "snaplen": snaplen}, "webrtc_session_id": webrtc_session_id})
        s.add(cap)
        s.commit()
        path = self.work / f"{cap.id}.pcapng"
        argv = [dumpcap, "-i", interface, "-f", plan.bpf, "-w", str(path),
                "-a", f"duration:{duration_s}", "-a", f"filesize:{max_mb * 1000}"]
        if snaplen:
            argv += ["-s", str(snaplen)]
        if max_packets:
            argv += ["-c", str(max_packets)]
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # private from birth
        os.close(fd)
        try:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.PIPE, start_new_session=True)
        except OSError as exc:
            path.unlink(missing_ok=True)
            cap.status, cap.error = "failed", {"code": "capture_unavailable", "message": str(exc)}
            s.commit()
            raise CaptureUnavailable(f"dumpcap could not start: {exc}") from exc
        lc = LiveCapture(cap.id, proc, path, time.monotonic(), project_id, cap.label or "",
                         None)
        with self._lock:
            self.live[cap.id] = lc
        threading.Thread(target=self._monitor, args=(lc,), name=f"six-cap-{cap.id}",
                         daemon=True).start()
        # Give dumpcap a moment to fail fast (bad filter, permissions) before reporting success.
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and proc.poll() is None \
                and b"Capturing on" not in lc.stderr and b"File:" not in lc.stderr:
            time.sleep(0.05)
        if proc.poll() is not None and proc.returncode != 0:
            lc.done.wait(15)
            s.refresh(cap)
            raise CaptureUnavailable(f"dumpcap failed: {(cap.error or {}).get('message', '')}",
                                     hint=(cap.error or {}).get("hint"))
        s.refresh(cap)  # the monitor thread may already have finalised a very short capture
        if cap.status == "starting":
            cap.status = "running"
            s.commit()
        audit.record(s, actor, "capture.started", cap.id, interface=interface, filter=plan.bpf,
                     hosts=list(plan.hosts), include_dns=include_dns, include_stun=include_stun,
                     limits=cap.request["limits"])
        self.bus.publish(s, kind="capture.started", severity="info",
                         summary=f"Packet capture started on {interface} "
                                 f"({len(plan.hosts)} in-scope host(s), ≤ {duration_s} s)",
                         data={"capture_id": cap.id, "interface": interface,
                               "filter": plan.bpf, "unresolved": plan.unresolved})
        return cap

    def stop(self, s: Session, capture_id: str, actor: str, wait: float = 15) -> Capture:
        cap = s.get(Capture, capture_id)
        if cap is None:
            raise NotFound(f"capture {capture_id} not found")
        lc = self.live.get(capture_id)
        if lc is None:
            if cap.status in ACTIVE:
                raise Conflict("capture is not running in this controller process")
            return cap
        lc.stop_reason = f"stopped by {actor}"
        if lc.proc.poll() is None:
            cap.status = "stopping"
            s.commit()
            lc.proc.send_signal(signal.SIGTERM)  # dumpcap closes the file cleanly
        audit.record(s, actor, "capture.stop_requested", capture_id)
        lc.done.wait(wait)
        s.refresh(cap)
        return cap

    def _monitor(self, lc: LiveCapture) -> None:
        assert lc.proc.stderr is not None
        last_pulse = 0.0
        fd = lc.proc.stderr.fileno()
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            lc.stderr += chunk
            del lc.stderr[:-20000]  # bounded
            m = list(_PACKETS.finditer(chunk))
            if m:
                lc.packets = int(m[-1].group(1))
            now = time.monotonic()
            if now - last_pulse >= 1:
                last_pulse = now
                self._pulse(lc)
        lc.proc.wait()
        try:
            self._finalize_live(lc)
        except Exception as exc:  # noqa: BLE001 — must never leave the capture "running"
            with self.db.session() as s:
                cap = s.get(Capture, lc.capture_id)
                if cap is not None:
                    cap.status = "failed"
                    cap.error = {"code": "internal_error", "message": f"{type(exc).__name__}: {exc}"}
                    s.commit()
        finally:
            with self._lock:
                self.live.pop(lc.capture_id, None)
            lc.done.set()

    def _pulse(self, lc: LiveCapture) -> None:
        try:
            size = lc.path.stat().st_size
        except OSError:
            size = 0
        self.bus.pulse(kind="capture.progress",
                       summary=f"{lc.label}: {lc.packets} packets",
                       data={"capture_id": lc.capture_id, "packets": lc.packets, "bytes": size,
                             "elapsed_s": round(time.monotonic() - lc.started, 1)})

    def _finalize_live(self, lc: LiveCapture) -> None:
        text = lc.stderr.decode("utf-8", "replace")
        rc = lc.proc.returncode
        with self.db.session() as s:
            cap = s.get(Capture, lc.capture_id)
            assert cap is not None
            cap.stopped_at = utcnow()
            size = lc.path.stat().st_size if lc.path.exists() else 0
            failed = rc not in (0, -signal.SIGTERM, 143) and "Packets captured" not in text
            if failed:
                hint = tools.permission_hint() if re.search(r"permission|not permitted", text,
                                                            re.I) else None
                cap.status = "failed"
                cap.error = {"code": "capture_failed",
                             "message": _last_error_line(text) or f"dumpcap exited with {rc}",
                             "hint": hint}
            if size > 0:
                try:
                    self._enforce_scope(cap, lc.path)
                except SixError as exc:
                    cap.status, cap.error, failed, size = "failed", exc.to_dict(), True, 0
            if size > 0:
                self._ingest_file(s, cap, lc.path,
                                  note=lc.stop_reason or "stop condition reached (duration/size/"
                                                         "packet limit)")
                if not failed:
                    cap.status = "stopped"
            elif not failed:
                cap.status = "stopped"
                cap.packet_count, cap.byte_count = 0, 0
                cap.analysis_status = "done"
                cap.summary = {"note": "no packets matched the capture filter"}
            lc.path.unlink(missing_ok=True)
            s.commit()
            self.bus.publish(s, kind="capture.stopped" if cap.status == "stopped" else
                             "capture.failed", severity="info" if cap.status == "stopped" else "medium",
                             summary=f"Capture '{cap.label}' {cap.status}: "
                                     f"{cap.packet_count or 0} packets",
                             data={"capture_id": cap.id, "status": cap.status,
                                   "packets": cap.packet_count, "error": cap.error},
                             evidence_ids=[cap.evidence_id] if cap.evidence_id else [])
            audit.record(s, "system", "capture.finished", cap.id, status=cap.status,
                         packets=cap.packet_count, evidence_id=cap.evidence_id)
            if cap.evidence_id:
                self.schedule_analysis(cap.id)

    def _enforce_scope(self, cap: Capture, path: Path) -> None:
        """Re-apply the capture scope with TShark before the file becomes evidence.

        Kernel BPF filtering normally guarantees this already; the second pass makes the stored
        evidence independent of the capture source (pipes, remote/extcap sources and some
        drivers do not apply capture filters) and records what, if anything, it removed.
        """
        t = self.tools()
        if not t.can_analyze:
            cap.request = {**cap.request, "scope_enforcement": {
                "applied": False, "reason": "tshark unavailable; relying on the capture filter"}}
            return
        plan = scopefilter.plan_from_request(cap.request or {})
        dfilter = scopefilter.display_filter(plan.addresses(), include_dns=plan.include_dns,
                                             include_stun=plan.include_stun,
                                             ports=plan.address_ports())
        before = pcapfile.inspect(path).packets
        out = path.with_suffix(".scoped.pcapng")
        with tempfile.TemporaryDirectory(prefix="six-tshark-") as cfg:
            res = subprocess.run(
                [t.require_tshark(), "-n", "-r", str(path), "-Y", dfilter, "-F", "pcapng",
                 "-w", str(out)], capture_output=True, text=True, timeout=600, check=False,
                env={**os.environ, "WIRESHARK_CONFIG_DIR": cfg})
        cut_short = "cut short in the middle of a packet" in res.stderr
        if (res.returncode != 0 and not cut_short) or not out.exists():
            out.unlink(missing_ok=True)
            path.unlink(missing_ok=True)  # never keep a file whose scope could not be verified
            raise CaptureUnavailable(f"scope enforcement failed: {res.stderr.strip()[:300]}",
                                     hint="the unverified capture was discarded")
        os.chmod(out, 0o600)
        after = pcapfile.inspect(out).packets
        os.replace(out, path)
        cap.request = {**cap.request, "scope_enforcement": {
            "applied": True, "display_filter": dfilter, "packets_captured": before,
            "source_incomplete": cut_short,
            "packets_kept": after, "packets_removed": before - after}}

    def ingest_agent_capture(self, s: Session, job: AgentJob, path: Path,
                             meta: dict[str, Any]) -> Capture:
        """A capture an agent recorded on its device for job ``job`` (already uploaded)."""
        hosts = job.params.get("hosts") or []
        resolved = meta.get("resolved") or {}
        # Only addresses for the hosts the job named, and only things that parse as IPs.
        clean = {h: [a for a in (resolved.get(h) or []) if scopefilter.parse_ip(str(a))]
                 for h in hosts}
        ep = s.get(Endpoint, job.endpoint_id)
        cap = Capture(id=new_id("cap"), project_id=job.project_id, endpoint_id=job.endpoint_id,
                      source="agent", label=f"{ep.label if ep else 'device'} — agent capture",
                      interface=str(meta.get("interface") or "")[:100] or None,
                      capture_filter=str(meta.get("filter") or "")[:2000] or None,
                      status="stopped", analysis_status="pending",
                      requested_by=job.requested_by, stopped_at=utcnow(),
                      request={"hosts": clean, "include_stun": bool(job.params.get("include_stun")),
                               "ports": {h: v for h, v in (job.params.get("ports") or {}).items()
                                         if h in clean},
                               "include_dns": False, "agent_job_id": job.id,
                               # the file as the device sent it (verified on upload); the stored
                               # evidence is that file after the controller re-applied the scope
                               "device_file": {"sha256": (meta.get("file") or {}).get("sha256"),
                                               "size": (meta.get("file") or {}).get("size"),
                                               "integrity": "verified"},
                               "limits": {"duration_s": job.params.get("duration_s"),
                                          "max_mb": round(job.params.get("max_kb", 0) / 1000, 2),
                                          "snaplen": job.params.get("snaplen", 0)}})
        s.add(cap)
        s.flush()
        self._enforce_scope(cap, path)
        self._ingest_file(s, cap, path, note=f"recorded on the device by agent {job.agent_id}")
        if cap.evidence_id is None:
            raise ValidationFailed("the uploaded capture is not a valid PCAP/PCAPNG file")
        s.commit()
        audit.record(s, "system", "capture.agent_uploaded", cap.id, job_id=job.id,
                     evidence_id=cap.evidence_id, packets=cap.packet_count)
        self.bus.publish(s, kind="capture.stopped", endpoint_id=cap.endpoint_id,
                         summary=f"Device capture received from {ep.label if ep else '?'}: "
                                 f"{cap.packet_count} packets",
                         data={"capture_id": cap.id, "status": cap.status, "job_id": job.id},
                         evidence_ids=[cap.evidence_id])
        self.schedule_analysis(cap.id)
        return cap

    # ------------------------------------------------------------------ import
    def import_file(self, s: Session, *, project_id: str, content: bytes, filename: str | None,
                    endpoint_id: str | None, label: str | None, actor: str,
                    wait: bool = False) -> Capture:
        if s.get(Project, project_id) is None:
            raise NotFound(f"project {project_id} not found")
        if endpoint_id and s.get(Endpoint, endpoint_id) is None:
            raise NotFound(f"endpoint {endpoint_id} not found")
        limit = self.settings.capture_import_max_mb * 1024 * 1024
        if len(content) > limit:
            raise ValidationFailed(f"file larger than {self.settings.capture_import_max_mb} MB",
                                   hint="split it with `editcap -c <packets>` and import parts")
        fd, tmp = tempfile.mkstemp(dir=self.work, prefix="import-", suffix=".bin")
        path = Path(tmp)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(content)
            pcapfile.inspect(path)  # raises InvalidCapture before anything is stored
            cap = Capture(id=new_id("cap"), project_id=project_id, endpoint_id=endpoint_id,
                          source="import", label=(label or filename or "imported capture")[:200],
                          status="imported", analysis_status="pending", requested_by=actor,
                          request={"filename": filename}, stopped_at=utcnow())
            s.add(cap)
            s.flush()
            self._ingest_file(s, cap, path, note=f"imported from {filename or 'upload'}")
            s.commit()
        finally:
            path.unlink(missing_ok=True)
        audit.record(s, actor, "capture.imported", cap.id, evidence_id=cap.evidence_id,
                     filename=filename, packets=cap.packet_count)
        self.bus.publish(s, kind="capture.imported", endpoint_id=endpoint_id,
                         summary=f"Capture imported: {cap.label} ({cap.packet_count} packets)",
                         data={"capture_id": cap.id, "file_info": cap.file_info},
                         evidence_ids=[cap.evidence_id] if cap.evidence_id else [])
        if wait:
            self.analyze(cap.id)
            s.refresh(cap)
        else:
            self.schedule_analysis(cap.id)
        return cap

    def _ingest_file(self, s: Session, cap: Capture, path: Path, note: str) -> None:
        try:
            info = pcapfile.inspect(path)
        except pcapfile.InvalidCapture as exc:
            cap.error = exc.to_dict()
            cap.analysis_status = "failed"
            return
        data = path.read_bytes()
        ev = self.store.put(s, data, media_type=MEDIA_TYPES[info.format], kind="pcap",
                            source=f"capture:{cap.source}", description=f"{cap.label} — {note}",
                            encrypted=True, project_id=cap.project_id,
                            endpoint_id=cap.endpoint_id)
        cap.evidence_id = ev.id
        cap.file_info = {**info.to_dict(), "sha256": ev.sha256, "size": ev.size, "note": note}
        cap.packet_count, cap.byte_count = info.packets, ev.size
        if info.truncated and cap.status not in ("failed",):
            cap.error = {"code": "incomplete_capture", "message": "; ".join(info.warnings),
                         "hint": "the complete records were kept and analysed"}

    # ------------------------------------------------------------------ analysis
    def schedule_analysis(self, capture_id: str) -> None:
        self.pool.submit(self._analyze_safely, capture_id)

    def _analyze_safely(self, capture_id: str) -> None:
        try:
            self.analyze(capture_id)
        except Exception:
            log.exception("capture analysis failed for %s", capture_id)

    def analyze(self, capture_id: str) -> None:
        with self.db.session() as s:
            cap = s.get(Capture, capture_id)
            if cap is None or cap.evidence_id is None:
                return
            t = self.tools()
            if not t.can_analyze:
                cap.analysis_status = "unavailable"
                cap.summary = {**(cap.summary or {}), "analysis_error": {
                    "code": "capture_unavailable", "message": "tshark is not installed",
                    "hint": "install Wireshark's command-line tools, then re-run analysis"}}
                s.commit()
                return
            cap.analysis_status = "running"
            s.commit()
            ev = s.get(Evidence, cap.evidence_id)
            assert ev is not None
            fd, tmp = tempfile.mkstemp(dir=self.work, prefix="analyze-", suffix=".pcapng")
            path = Path(tmp)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(self.store.read(ev))
                ctx = self._context(s, cap)
                an = Analyzer(ctx)
                dres = DissectResult()
                for pkt in dissect(t.require_tshark(), path, dres):
                    an.feed(pkt)
                res = an.finish([ev.id])
                self._persist(s, cap, res, dres, t)
            except SixError as exc:
                s.rollback()
                cap = s.get(Capture, capture_id)
                assert cap is not None
                cap.analysis_status = "failed"
                cap.summary = {**(cap.summary or {}), "analysis_error": exc.to_dict()}
                s.commit()
                self.bus.publish(s, kind="capture.analysis_failed", severity="medium",
                                 summary=f"Capture analysis failed: {exc.message}",
                                 data={"capture_id": capture_id, "error": exc.to_dict()})
                raise
            except Exception as exc:
                s.rollback()
                cap = s.get(Capture, capture_id)
                assert cap is not None
                cap.analysis_status = "failed"
                cap.summary = {**(cap.summary or {}), "analysis_error": {
                    "code": "internal_error", "message": f"{type(exc).__name__}: {exc}",
                    "hint": "see controller logs; this is a SIX defect"}}
                s.commit()
                raise
            finally:
                path.unlink(missing_ok=True)

    def _context(self, s: Session, cap: Capture) -> Context:
        from strangerx.services import guard_for_project

        guard = guard_for_project(s, cap.project_id) if cap.project_id else ScopeGuard()
        ip_hosts = scopefilter.ip_to_scope_host((cap.request or {}).get("hosts") or {})
        label = "controller"
        resolvers = None
        if cap.endpoint_id:
            ep = s.get(Endpoint, cap.endpoint_id)
            label = ep.label if ep else cap.endpoint_id
            job = s.scalars(select(AgentJob).where(
                AgentJob.endpoint_id == cap.endpoint_id, AgentJob.op == "net.dns",
                AgentJob.status == "done").order_by(AgentJob.finished_at.desc())).first()
            if job and job.result:
                resolvers = [str(r.get("address", r)) if isinstance(r, dict) else str(r)
                             for r in job.result.get("resolvers", [])]
        return Context(guard, ip_hosts, self._candidates(s, cap.project_id), resolvers,
                       cap.endpoint_id, label, self.settings.capture_max_packet_rows)

    def _candidates(self, s: Session, project_id: str | None) -> list[CandRef]:
        if project_id is None:
            return []
        eps = {e.id for e in s.scalars(select(Endpoint).where(Endpoint.project_id == project_id))}
        sessions = [w for w in s.scalars(select(WebRTCSession)) if w.endpoint_id in eps]
        out: list[CandRef] = []
        for w in sessions:
            sel = s.scalars(select(CandidatePair).where(CandidatePair.session_id == w.id,
                                                        CandidatePair.selected.is_(True))).first()
            sel_ids = {sel.local_candidate_stats_id, sel.remote_candidate_stats_id} if sel else set()
            for c in s.scalars(select(IceCandidate).where(IceCandidate.session_id == w.id)):
                if c.address and scopefilter.parse_ip(c.address):
                    out.append(CandRef(w.id, w.label or w.id, c.candidate_type, c.side, c.address,
                                       c.port, c.stats_id in sel_ids))
        return out

    def _persist(self, s: Session, cap: Capture, res: Any, dres: DissectResult,
                 t: Tools) -> None:
        s.execute(delete(Packet).where(Packet.capture_id == cap.id))
        s.execute(delete(CaptureFlow).where(CaptureFlow.capture_id == cap.id))
        ids: dict[int, str] = {}
        for f in res.flows:
            row = CaptureFlow(id=new_id("flow"), capture_id=cap.id, transport=f.transport,
                              client=f.client, client_port=f.client_port, server=f.server,
                              server_port=f.server_port, app_protocol=f.app_protocol,
                              attribution=f.attribution, scope_host=f.scope_host,
                              packets=f.packets, bytes=f.bytes, first_ts=to_dt(f.first_ts),
                              last_ts=to_dt(f.last_ts), meta=flow_meta(f))
            s.add(row)
            ids[id(f)] = row.id
        for r in res.packets:
            s.add(Packet(id=new_id("pkt"), capture_id=cap.id, flow_id=ids.get(id(r["flow"])),
                         frame_no=r["frame_no"], ts=to_dt(r["ts"]), protocol=r["protocol"],
                         src=r["src"], dst=r["dst"], length=r["length"],
                         info={k: v for k, v in r["info"].items() if v not in (None, [], "")}))
        s.flush()
        result = engine.process(s, self.bus, project_id=cap.project_id or "",
                                assessment_id=cap.assessment_id, observations=res.observations,
                                endpoint_id=cap.endpoint_id) if cap.project_id else None
        cap.summary = {**res.summary, "dissector": {"tshark": t.tshark_version,
                                                     "warnings": dres.warnings,
                                                     "truncated": dres.truncated},
                       "observations": len(res.observations),
                       "new_findings": [f.id for f in result.new_findings] if result else [],
                       "reobserved_findings": [f.id for f in result.reobserved] if result else []}
        cap.analysis_status = "done"
        s.commit()
        self.bus.publish(s, kind="capture.analyzed", endpoint_id=cap.endpoint_id,
                         summary=f"Capture '{cap.label}' analysed: {len(res.flows)} attributable "
                                 f"flow(s), {res.summary['out_of_scope']['flows']} out-of-scope "
                                 "flow(s) counted only",
                         data={"capture_id": cap.id, "flows": len(res.flows),
                               "observations": len(res.observations),
                               "new_findings": len(result.new_findings) if result else 0},
                         evidence_ids=[cap.evidence_id] if cap.evidence_id else [])

    # ------------------------------------------------------------------ lifecycle
    def recover(self) -> None:
        """After a restart: ingest orphaned live captures as 'interrupted'; resume analyses."""
        with self.db.session() as s:
            for cap in s.scalars(select(Capture).where(Capture.status.in_(ACTIVE))):
                path = self.work / f"{cap.id}.pcapng"
                cap.stopped_at = cap.stopped_at or utcnow()
                if path.exists() and path.stat().st_size > 0:
                    try:
                        self._enforce_scope(cap, path)
                        self._ingest_file(s, cap, path, note="recovered after controller "
                                                             "restart; capture was interrupted")
                    except (SixError, pcapfile.InvalidCapture) as exc:
                        cap.error = exc.to_dict()
                    path.unlink(missing_ok=True)
                cap.status = "interrupted"
                cap.error = cap.error or {"code": "interrupted",
                                          "message": "the controller stopped while capturing",
                                          "hint": "the partial file was kept and analysed"}
                s.commit()
                audit.record(s, "system", "capture.interrupted", cap.id,
                             evidence_id=cap.evidence_id)
            pending = [c.id for c in s.scalars(select(Capture).where(
                Capture.analysis_status.in_(("pending", "running")),
                Capture.evidence_id.is_not(None)))]
        for cid in pending:
            self.schedule_analysis(cid)

    def shutdown(self) -> None:
        with self._lock:
            running = list(self.live.values())
        for lc in running:
            lc.stop_reason = "controller shutting down"
            if lc.proc.poll() is None:
                lc.proc.send_signal(signal.SIGTERM)
        for lc in running:
            lc.done.wait(10)
        self.pool.shutdown(wait=False, cancel_futures=True)


def flow_meta(f: Flow) -> dict[str, Any]:
    m: dict[str, Any] = {}
    if f.transport == "tcp":
        m["tcp"] = {"syn": f.syn, "syn_ack": f.synack, "resets": f.rst, "fins": f.fin,
                    "retransmissions": f.retrans, "fast_retransmissions": f.fast_retrans,
                    "lost_segments": f.lost, "duplicate_acks": f.dupack,
                    "handshake_rtt_ms": round(f.initial_rtt * 1000, 2) if f.initial_rtt else None}
    if f.sni or f.tls_negotiated or f.alpn_offered:
        from strangerx.capture.analysis import TLS_NAMES
        m["tls"] = {"sni": sorted(f.sni), "alpn_offered": f.alpn_offered,
                    "alpn_selected": f.alpn_selected, "client_versions": f.tls_offered,
                    "negotiated": TLS_NAMES.get(f.tls_negotiated or 0), "alerts": f.tls_alerts}
    if f.quic_versions:
        m["quic"] = {"versions": sorted(f.quic_versions)}
    if f.protos["http"]:
        m["http"] = {"hosts": sorted(f.http_hosts), "methods": dict(f.http_methods),
                     "status_codes": dict(f.http_status)}
    if f.dns_names:
        m["dns"] = {"names": sorted(f.dns_names)}
    if f.stun:
        m["stun"] = {"messages": len(f.stun),
                     "methods": sorted({f"{x.method} {x.cls}" for x in f.stun}),
                     "username_present": any(x.username for x in f.stun),
                     "software": sorted({x.software for x in f.stun if x.software})}
    if f.rtp_packets or f.dtls_handshake:
        m["media"] = {"rtp_packets": f.rtp_packets, "rtcp_packets": f.rtcp_packets,
                      "ssrcs": len(f.rtp_ssrcs - {""}), "payload_types": sorted(f.rtp_pts - {""}),
                      "dtls_handshake": f.dtls_handshake,
                      "payload": "encrypted (DTLS-SRTP); not decoded"}
    if f.webrtc:
        m["webrtc"] = f.webrtc
    return m


def _last_error_line(text: str) -> str:
    lines = [ln.strip() for ln in re.split(r"[\r\n]+", text) if ln.strip()]
    errs = [ln for ln in lines if not ln.startswith(("Capturing on", "File:", "Packets"))]
    return (errs[-1] if errs else "")[:400]
