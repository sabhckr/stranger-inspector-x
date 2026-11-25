"""Ingest of browser-extension capture batches.

The extension already redacts before sending; the controller redacts again
(defence in depth), enforces scope per event, stores each batch as encrypted
evidence and runs the same deterministic analyzers used elsewhere.

Trust note: page-instrumentation events (``rtc.*``, ``ws.*``, ``page.*``) are
produced inside the target page's JavaScript realm. The page could forge or
suppress them. They are reliable for observing your *own* deployment, and the
analysis records ``source=page_instrumentation`` so reports can say so.
``http.*`` and ``nav.*`` events come from the browser's webRequest/webNavigation
APIs and cannot be forged by the page.
"""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from strangerx.analyzers.base import HttpExchange, Obs
from strangerx.analyzers.cookies import analyze_cookies
from strangerx.analyzers.http_security import analyze_headers
from strangerx.analyzers.webrtc.analysis import analyze_getstats, analyze_sdp
from strangerx.analyzers.webrtc.candidates import visibility_for
from strangerx.analyzers.webrtc.sdp import parse_sdp, redact_sdp
from strangerx.analyzers.webrtc.stats import PeerConnectionStats
from strangerx.core.ids import new_id, utcnow
from strangerx.core.redact import is_sensitive_key, redact_header, redact_text, redact_url
from strangerx.core.scope import ScopeGuard
from strangerx.db.models import BrowserSession, CandidatePair, IceCandidate, WebRTCSession
from strangerx.events.bus import EventBus
from strangerx.evidence.store import EvidenceStore
from strangerx.findings import engine

DOCUMENT_TYPES = ("main_frame", "sub_frame")
ACTIVE_INITIATORS = ("script", "iframe", "link", "css", "xmlhttprequest", "fetch", "beacon",
                     "other", "embed", "object")
KNOWN_KINDS = {
    "http.response", "http.redirect", "http.error", "nav.committed",
    "ws.open", "ws.close", "ws.error", "ws.stats",
    "rtc.created", "rtc.state", "rtc.sdp", "rtc.candidate", "rtc.stats", "rtc.closed",
    "page.resources", "page.csp_violation", "page.error", "page.console_error",
    "page.media_request", "page.geolocation_request", "page.storage", "session.paused",
    "session.resumed",
}
NOTABLE = {"nav.committed", "http.redirect", "http.error", "ws.open", "ws.close", "ws.error",
           "rtc.created", "rtc.state", "rtc.closed", "page.csp_violation", "page.error",
           "page.console_error", "page.media_request", "page.geolocation_request",
           "session.paused", "session.resumed"}
MAX_TEXT = 2000


def _host(url: str | None) -> str | None:
    try:
        return urlsplit(url or "").hostname
    except ValueError:
        return None


def _origin(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


def _strip(url: str) -> str:
    """URL without query/fragment, for dedupe keys and assets."""
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}{p.path}"


@dataclass
class SessionMemory:
    """Per-session analysis state (rebuilt lazily after a controller restart)."""

    analyzed: set[str] = field(default_factory=set)
    third_party: set[str] = field(default_factory=set)
    rtc_sessions: dict[str, str] = field(default_factory=dict)  # pc_id -> WebRTCSession.id
    rtc_fingerprints: dict[str, str] = field(default_factory=dict)


@dataclass
class BatchResult:
    accepted: int = 0
    rejected_out_of_scope: int = 0
    rejected_invalid: int = 0
    duplicate: bool = False
    evidence_id: str | None = None
    observations: int = 0
    new_findings: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


def sanitize(kind: str, data: dict[str, Any]) -> dict[str, Any]:
    """Server-side redaction of one event payload (the extension redacts too)."""
    d = dict(data)
    for k in ("url", "redirect_url", "page_url", "document_uri", "blocked_uri", "source",
              "initiator", "tab_url"):
        if isinstance(d.get(k), str):
            d[k] = redact_url(d[k])[:MAX_TEXT]
    if isinstance(d.get("headers"), list):
        d["headers"] = [[str(h[0])[:200], redact_header(str(h[0]), str(h[1]))[:MAX_TEXT]]
                        for h in d["headers"] if isinstance(h, list | tuple) and len(h) == 2][:200]
    if kind == "rtc.sdp" and isinstance(d.get("sdp"), str):
        d["sdp"] = redact_sdp(d["sdp"])[:200_000]
    if kind == "rtc.created" and isinstance(d.get("config"), dict):
        cfg = dict(d["config"])
        servers = []
        for s in cfg.get("ice_servers") or []:
            if isinstance(s, dict):
                urls = s.get("urls")
                urls = [urls] if isinstance(urls, str) else list(urls or [])
                servers.append({"urls": [str(u)[:300] for u in urls][:10],
                                "has_credential": bool(s.get("has_credential"))})
        cfg["ice_servers"] = servers
        cfg.pop("certificates", None)
        d["config"] = cfg
    if kind == "page.storage":
        for k in ("local_keys", "session_keys"):
            d[k] = [str(x)[:200] for x in (d.get(k) or [])][:500]
    for k in ("message", "reason"):
        if isinstance(d.get(k), str):
            d[k] = redact_text(d[k])[:MAX_TEXT]
    if kind == "page.resources":
        d["entries"] = [{"url": redact_url(str(e.get("url", "")))[:MAX_TEXT],
                         "initiator_type": str(e.get("initiator_type", ""))[:40],
                         "protocol": str(e.get("protocol", ""))[:20]}
                        for e in (d.get("entries") or []) if isinstance(e, dict)][:1000]
    return d


class BrowserIngest:
    def __init__(self, store: EvidenceStore, bus: EventBus) -> None:
        self.store = store
        self.bus = bus
        self._mem: dict[str, SessionMemory] = {}
        self._locks: dict[str, threading.Lock] = {}
        self._guard_lock = threading.Lock()

    def _lock(self, sid: str) -> threading.Lock:
        with self._guard_lock:
            return self._locks.setdefault(sid, threading.Lock())

    def memory(self, sid: str) -> SessionMemory:
        return self._mem.setdefault(sid, SessionMemory())

    # ------------------------------------------------------------------ entry point

    def ingest(self, session: Session, bs: BrowserSession, guard: ScopeGuard, seq: int,
               events: list[dict[str, Any]]) -> BatchResult:
        with self._lock(bs.id):
            return self._ingest(session, bs, guard, seq, events)

    def _ingest(self, session: Session, bs: BrowserSession, guard: ScopeGuard, seq: int,
                events: list[dict[str, Any]]) -> BatchResult:
        res = BatchResult()
        if seq <= bs.last_batch_seq:
            res.duplicate = True  # retried upload of a batch we already stored
            return res
        clean: list[dict[str, Any]] = []
        for ev in events:
            kind = ev.get("kind")
            data = ev.get("data")
            if kind not in KNOWN_KINDS or not isinstance(data, dict):
                res.rejected_invalid += 1
                continue
            data = sanitize(kind, data)
            tab_url = ev.get("tab_url") if isinstance(ev.get("tab_url"), str) else None
            tab_host = _host(tab_url) if tab_url else None
            # The page the event came from must be in scope.
            if tab_host is None or not guard.covers_host(tab_host):
                res.rejected_out_of_scope += 1
                continue
            # webRequest-level events describe a URL; first-party detail only for in-scope hosts.
            if kind.startswith("http.") and not guard.covers_host(_host(data.get("url")) or ""):
                res.rejected_out_of_scope += 1
                continue
            clean.append({"t": str(ev.get("t", ""))[:40], "kind": kind,
                          "tab_url": redact_url(tab_url or ""), "data": data})
        res.accepted = len(clean)
        bs.last_batch_seq = seq
        counters = dict(bs.counters or {})
        for k in ("accepted", "rejected_out_of_scope", "rejected_invalid"):
            counters[k] = counters.get(k, 0) + getattr(res, k)
        counters["batches"] = counters.get("batches", 0) + 1
        bs.counters = counters
        if not clean:
            session.commit()
            return res
        blob = json.dumps({"browser_session_id": bs.id, "seq": seq, "origin": bs.origin,
                           "events": clean}, separators=(",", ":"), default=str).encode()
        ev_row = self.store.put(session, blob, media_type="application/json",
                                kind="browser_capture", source="extension",
                                description=f"Browser capture batch {seq} · {bs.origin}",
                                encrypted=True, project_id=bs.project_id,
                                assessment_id=bs.assessment_id, endpoint_id=bs.endpoint_id)
        session.commit()
        res.evidence_id = ev_row.id
        observations = self._analyze(session, bs, clean, ev_row.id)
        for ev in clean:
            if ev["kind"] in NOTABLE:
                self.bus.publish(session, kind=f"browser.{ev['kind']}",
                                 summary=_summary(ev), endpoint_id=bs.endpoint_id,
                                 assessment_id=bs.assessment_id,
                                 severity="low" if ev["kind"] in ("page.error", "http.error",
                                                                   "page.csp_violation") else "info",
                                 data={"browser_session_id": bs.id, **_small(ev["data"])},
                                 evidence_ids=[ev_row.id])
        kinds: dict[str, int] = {}
        for ev in clean:
            kinds[ev["kind"]] = kinds.get(ev["kind"], 0) + 1
        self.bus.publish(session, kind="browser.batch", endpoint_id=bs.endpoint_id,
                         summary=f"Browser capture: {len(clean)} events from {bs.origin}",
                         data={"browser_session_id": bs.id, "seq": seq, "kinds": kinds,
                               "rejected_out_of_scope": res.rejected_out_of_scope},
                         evidence_ids=[ev_row.id])
        if observations:
            out = engine.process(session, self.bus, project_id=bs.project_id or "",
                                 assessment_id=bs.assessment_id, observations=observations,
                                 endpoint_id=bs.endpoint_id)
            res.observations = len(out.observations)
            res.new_findings = [f.id for f in out.new_findings]
        return res

    # ------------------------------------------------------------------ analysis

    def _analyze(self, session: Session, bs: BrowserSession, events: list[dict[str, Any]],
                 evidence_id: str) -> list[Obs]:
        mem = self.memory(bs.id)
        obs: list[Obs] = []
        ev = [evidence_id]

        def once(key: str) -> bool:
            if key in mem.analyzed:
                return False
            mem.analyzed.add(key)
            return True

        for e in events:
            k, d, tab = e["kind"], e["data"], e["tab_url"]
            if k == "http.response":
                url = str(d.get("url", ""))
                rtype = d.get("type")
                headers = [(h[0], h[1]) for h in d.get("headers", [])]
                ct = next((v for n, v in headers if n.lower() == "content-type"), "")
                exch = HttpExchange(url=url, status=int(d.get("status") or 0), headers=headers,
                                    content_type=ct, evidence_id=evidence_id)
                if rtype in DOCUMENT_TYPES and once(f"doc:{_strip(url)}"):
                    obs += [_tag(o) for o in analyze_headers(exch)]
                if any(n.lower() == "set-cookie" for n, _ in headers) and \
                        once(f"cookies:{_strip(url)}:{_cookie_names(headers)}"):
                    obs += [_tag(o) for o in analyze_cookies(exch)]
            elif k == "ws.open":
                url = str(d.get("url", ""))
                if tab.startswith("https://") and url.startswith("ws://") and once(f"wsi:{url}"):
                    obs.append(Obs("browser", "http_security", "websocket.insecure", "fail", url,
                                   f"The HTTPS page {_origin(tab)} opened an unencrypted "
                                   f"WebSocket to {url}; traffic (e.g. signaling, chat) is "
                                   "readable and modifiable on the network path.",
                                   {"page": _origin(tab), "url": url, "source": "page_instrumentation"},
                                   ["network_path", "application_server"], ev, bs.endpoint_id))
                host = _host(url)
                if host and host != _host(tab) and host not in mem.third_party:
                    mem.third_party.add(host)
            elif k == "rtc.created":
                cfg = d.get("config") or {}
                pc = str(d.get("pc_id", "?"))
                if once(f"rtccfg:{pc}"):
                    servers = cfg.get("ice_servers") or []
                    turn = [u for s in servers for u in s.get("urls", []) if
                            str(u).startswith(("turn:", "turns:"))]
                    policy = cfg.get("iceTransportPolicy") or "all"
                    obs.append(Obs("browser", "webrtc", "webrtc.ice_config", "info",
                                   f"webrtc:{_origin(tab)}:{pc}",
                                   f"RTCPeerConnection created with iceTransportPolicy '{policy}' "
                                   f"and {len(servers)} ICE server(s), {len(turn)} TURN URL(s)."
                                   + (" Non-relay candidates are allowed, so peers can learn "
                                      "each other's addresses." if policy != "relay" else ""),
                                   {"policy": policy, "ice_servers": servers,
                                    "source": "page_instrumentation"},
                                   ["local_device", "application_server"], ev, bs.endpoint_id))
                    self._patch_rtc(session, bs, pc, mem, {"ice_config": {
                        "policy": policy, "ice_servers": servers}})
            elif k == "rtc.state":
                pc = str(d.get("pc_id", "?"))
                self._patch_rtc(session, bs, pc, mem, None, state=(d.get("which"), d.get("state"),
                                                                   e["t"]))
            elif k == "rtc.sdp":
                pc = str(d.get("pc_id", "?"))
                side = "local" if d.get("side") == "local" else "remote"
                sdp_text = str(d.get("sdp", ""))
                if sdp_text and once(f"sdp:{pc}:{side}:{d.get('type')}"):
                    parsed = parse_sdp(sdp_text, side)
                    obs += [_tag(o) for o in analyze_sdp(
                        parsed, f"sdp:{_origin(tab)}:{pc}:{side}", bs.endpoint_id, evidence_id)]
            elif k == "rtc.stats":
                pc = str(d.get("pc_id", "?"))
                stats = d.get("stats")
                if isinstance(stats, list):
                    obs += self._rtc_stats(session, bs, pc, stats, evidence_id, mem, tab)
            elif k == "page.resources":
                page = str(d.get("page_url") or tab)
                own = _host(page) or ""
                for r in d.get("entries", []):
                    url = r.get("url", "")
                    h = _host(url)
                    if page.startswith("https://") and url.startswith("http://") and \
                            once(f"mixed:{_strip(url)}"):
                        active = r.get("initiator_type") in ACTIVE_INITIATORS
                        obs.append(Obs("browser", "http_security",
                                       f"mixed_content.{'active' if active else 'passive'}",
                                       "fail" if active else "weak", page,
                                       f"HTTPS page loaded {r.get('initiator_type')} over plain "
                                       f"HTTP at runtime: {url[:200]}",
                                       {"url": url, "initiator_type": r.get("initiator_type"),
                                        "source": "page_instrumentation"},
                                       ["network_path"], ev, bs.endpoint_id))
                    if h and h != own and not h.endswith("." + own):
                        mem.third_party.add(h)
            elif k == "page.csp_violation":
                blocked = _host(d.get("blocked_uri")) or d.get("blocked_uri")
                if once(f"cspv:{d.get('violated_directive')}:{blocked}"):
                    obs.append(Obs("browser", "http_security", "csp.violation", "info",
                                   _origin(tab),
                                   f"CSP {d.get('disposition', 'enforce')} violation: "
                                   f"{d.get('violated_directive')} blocked {d.get('blocked_uri')}",
                                   {**d, "source": "page_instrumentation"}, ["local_device"], ev,
                                   bs.endpoint_id))
            elif k == "page.geolocation_request" and once("geo"):
                obs.append(Obs("browser", "privacy", "privacy.geolocation_request", "weak",
                               _origin(tab),
                               "The page requested the device's geolocation. Precise location "
                               "is not needed for anonymous video chat and is far more "
                               "identifying than an IP-based estimate.",
                               {**d, "source": "page_instrumentation"},
                               ["local_device", "application_server"], ev, bs.endpoint_id))
            elif k == "page.media_request" and \
                    once(f"media:{d.get('audio')}:{d.get('video')}:{d.get('outcome')}"):
                obs.append(Obs("browser", "privacy", "privacy.media_request", "info", _origin(tab),
                               f"getUserMedia requested audio={d.get('audio')} "
                               f"video={d.get('video')}; outcome {d.get('outcome')}.",
                               {**d, "source": "page_instrumentation"}, ["local_device"], ev,
                               bs.endpoint_id))
            elif k == "page.storage":
                names = [n for n in (d.get("local_keys") or []) if is_sensitive_key(n)]
                if names and once("storage:" + ",".join(sorted(names))):
                    obs.append(Obs("browser", "http_security", "storage.token_like_key", "weak",
                                   _origin(tab),
                                   f"localStorage holds key(s) named like credentials "
                                   f"({', '.join(names[:10])}). Anything in localStorage is "
                                   "readable by any script on the origin, including injected "
                                   "ones. Values were not read.",
                                   {"keys": names, "source": "page_instrumentation"},
                                   ["local_device"], ev, bs.endpoint_id))
        if mem.third_party and once("tp:" + ",".join(sorted(mem.third_party))):
            obs.append(Obs("browser", "privacy", "privacy.third_party_origins", "info",
                           bs.origin or "", f"At runtime the page contacted {len(mem.third_party)} "
                           "third-party host(s); each learns the visitor's IP address and "
                           "user agent.", {"hosts": sorted(mem.third_party)}, ["third_party"],
                           ev, bs.endpoint_id))
        return obs

    # ------------------------------------------------------------------ WebRTC session upkeep

    def _rtc_session(self, session: Session, bs: BrowserSession, pc_id: str,
                     mem: SessionMemory) -> dict[str, Any]:
        ws_id = mem.rtc_sessions.get(pc_id)
        ws = session.get(WebRTCSession, ws_id) if ws_id else None
        if ws is None:
            for cand in session.scalars(select(WebRTCSession).where(
                    WebRTCSession.source == "extension")):
                if cand.summary.get("browser_session_id") == bs.id and \
                        cand.summary.get("pc_id") == pc_id:
                    ws = cand
                    break
        if ws is None:
            ws = WebRTCSession(id=new_id("rtc"), assessment_id=bs.assessment_id,
                               endpoint_id=bs.endpoint_id, source="extension",
                               label=f"{_host(bs.origin) or bs.origin} · {pc_id}",
                               summary={"browser_session_id": bs.id, "pc_id": pc_id,
                                        "state_history": []})
            session.add(ws)
            session.flush()
        mem.rtc_sessions[pc_id] = ws.id
        return {"row": ws}

    def _patch_rtc(self, session: Session, bs: BrowserSession, pc_id: str, mem: SessionMemory,
                   patch: dict[str, Any] | None, state: tuple[Any, Any, str] | None = None) -> None:
        ws: WebRTCSession = self._rtc_session(session, bs, pc_id, mem)["row"]
        summary = dict(ws.summary)
        if patch:
            summary.update(patch)
        if state:
            hist = list(summary.get("state_history", []))
            hist.append({"which": state[0], "state": state[1], "t": state[2]})
            summary["state_history"] = hist[-200:]
        ws.summary = summary
        session.commit()

    def _rtc_stats(self, session: Session, bs: BrowserSession, pc_id: str,
                   stats: list[dict[str, Any]], evidence_id: str, mem: SessionMemory,
                   tab: str) -> list[Obs]:
        reports = {str(r.get("id", i)): r for i, r in enumerate(stats) if isinstance(r, dict)
                   and "type" in r}
        pc = PeerConnectionStats(label=f"{_host(tab)}:{pc_id}", reports=reports)
        an = analyze_getstats(pc, bs.endpoint_id, evidence_id)
        ws: WebRTCSession = self._rtc_session(session, bs, pc_id, mem)["row"]
        keep = {k: ws.summary.get(k) for k in ("browser_session_id", "pc_id", "state_history",
                                               "ice_config") if k in ws.summary}
        ws.summary = {**an.summary(), **keep, "last_stats_at": utcnow().isoformat()}
        ws.selected_pair_id = an.selected.stats_id if an.selected else None
        ws.evidence_id = evidence_id
        session.execute(delete(IceCandidate).where(IceCandidate.session_id == ws.id))
        session.execute(delete(CandidatePair).where(CandidatePair.session_id == ws.id))
        for c in an.candidates:
            session.add(IceCandidate(
                id=new_id("ice"), session_id=ws.id, stats_id=c.stats_id, side=c.side,
                candidate_type=c.candidate_type, protocol=c.protocol, address=c.address,
                address_class=c.address_class, port=c.port, relay_protocol=c.relay_protocol,
                network_type=c.network_type, visible_to=visibility_for(c, c.side == "remote")))
        for p in an.pairs:
            session.add(CandidatePair(
                id=new_id("pair"), session_id=ws.id, stats_id=p.stats_id,
                local_candidate_stats_id=p.local_id, remote_candidate_stats_id=p.remote_id,
                state=p.state, nominated=p.nominated, selected=p.selected,
                current_rtt=p.current_rtt, bytes_sent=p.bytes_sent,
                bytes_received=p.bytes_received))
        session.commit()
        fp = hashlib.sha256(json.dumps(
            [sorted(f"{c.side}:{c.stats_id}:{c.address}" for c in an.candidates),
             an.selected.stats_id if an.selected else None]).encode()).hexdigest()
        if mem.rtc_fingerprints.get(pc_id) == fp:
            return []  # same candidates and selected pair as last time: nothing new to analyze
        mem.rtc_fingerprints[pc_id] = fp
        # Quality/DTLS observations repeat every poll; keep them only when the path changes.
        for o in an.observations:
            o.asset = f"webrtc:{_origin(tab)}:{pc_id}"
            o.data = {**o.data, "source": "page_instrumentation"}
        return an.observations


def _tag(o: Obs) -> Obs:
    o.analyzer = f"browser:{o.analyzer}"
    return o


def _cookie_names(headers: list[tuple[str, str]]) -> str:
    return ",".join(sorted(v.split("=", 1)[0].strip() for n, v in headers
                           if n.lower() == "set-cookie"))


def _small(d: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in d.items() if k not in ("headers", "stats", "sdp", "entries")}


def _summary(ev: dict[str, Any]) -> str:
    d, k = ev["data"], ev["kind"]
    if k == "nav.committed":
        return f"Navigated to {d.get('url')}"
    if k == "http.redirect":
        return f"Redirect {d.get('status')} {d.get('url')} → {d.get('redirect_url')}"
    if k == "http.error":
        return f"Request failed ({d.get('error')}): {d.get('url')}"
    if k.startswith("ws."):
        extra = f" code {d.get('code')}" if k == "ws.close" else ""
        return f"WebSocket {k[3:]}{extra}: {d.get('url')}"
    if k == "rtc.state":
        return f"RTCPeerConnection {d.get('pc_id')} {d.get('which')} → {d.get('state')}"
    if k == "rtc.created":
        return f"RTCPeerConnection {d.get('pc_id')} created"
    if k == "rtc.closed":
        return f"RTCPeerConnection {d.get('pc_id')} closed"
    if k == "page.csp_violation":
        return f"CSP violation: {d.get('violated_directive')} blocked {d.get('blocked_uri')}"
    if k in ("page.error", "page.console_error"):
        return f"Page error: {str(d.get('message', ''))[:200]}"
    if k == "page.media_request":
        return f"getUserMedia audio={d.get('audio')} video={d.get('video')} → {d.get('outcome')}"
    if k == "page.geolocation_request":
        return "Page requested geolocation"
    return k
