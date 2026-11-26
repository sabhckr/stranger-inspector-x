"""Turn dissected packets into attributable flows, metadata and observations.

Privacy rule: a flow is kept (as a row, with metadata) only when it is attributable to the
assessment, i.e.

* ``in_scope`` — it talks to an in-scope host (by TLS/QUIC SNI or HTTP Host when present,
  otherwise by an address resolved for an in-scope name before or during the capture), or
* ``webrtc_session`` — its endpoints match ICE candidates of a recorded WebRTC session, or
* ``webrtc_unattributed`` — it carries STUN/DTLS/RTP but matches no recorded session (labelled
  so: it may belong to any WebRTC application on the device).

Everything else is only counted. Out-of-scope DNS names and SNI values are never stored.
Encrypted payloads are never presented as content: TLS/QUIC/DTLS/SRTP contribute handshake
metadata and sizes only.
"""

from __future__ import annotations

import re
import statistics
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from strangerx.analyzers.base import Obs
from strangerx.analyzers.webrtc.analysis import EXPOSING, mask_ip
from strangerx.analyzers.webrtc.candidates import classify_address
from strangerx.capture.dissect import Packet
from strangerx.capture.scopefilter import parse_ip
from strangerx.core.scope import ScopeGuard

A = "capture"
TLS_NAMES = {0x0300: "SSLv3", 0x0301: "TLSv1", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2",
             0x0304: "TLSv1.3"}
OBSOLETE_TLS = {0x0300, 0x0301, 0x0302}
STUN_METHODS = {0x001: "Binding", 0x003: "Allocate", 0x004: "Refresh", 0x006: "Send",
                0x007: "Data", 0x008: "CreatePermission", 0x009: "ChannelBind"}
STUN_CLASSES = {0: "request", 1: "indication", 2: "success", 3: "error"}
TURN_METHODS = {"Allocate", "Refresh", "Send", "Data", "CreatePermission", "ChannelBind"}
ADDRESS_ATTRS = {0x0001: "mapped", 0x0020: "xor_mapped", 0x8020: "xor_mapped",
                 0x0016: "relayed", 0x0012: "peer", 0x802B: "response_origin",
                 0x802C: "other_address", 0x0004: "source", 0x0005: "changed"}
WELL_KNOWN_SERVER_PORTS = {53, 80, 443, 853, 3478, 5349, 8080, 8443, 19302}
TURN_REST_USER = re.compile(r"^(\d{9,11}):(.+)$")
MAX_NOTABLE_PER_FLOW = 60
MAX_RTT_SAMPLES = 5000


@dataclass(frozen=True)
class CandRef:
    session_id: str
    session_label: str
    candidate_type: str
    side: str
    address: str
    port: int | None
    selected: bool


@dataclass
class Context:
    guard: ScopeGuard
    ip_hosts: dict[str, str] = field(default_factory=dict)  # address -> in-scope host
    candidates: list[CandRef] = field(default_factory=list)
    configured_resolvers: list[str] | None = None
    observer: str | None = None  # endpoint id the capture was taken on
    observer_label: str = "controller"
    max_packet_rows: int = 20000


@dataclass
class StunMsg:
    method: str
    cls: str
    addresses: dict[str, list[str]]
    lifetime: int | None
    error: int | None
    username: str | None  # used for classification only; never stored
    software: str | None
    transport: int | None


@dataclass
class Flow:
    transport: str
    client: str
    client_port: int | None
    server: str
    server_port: int | None
    first_ts: float
    last_ts: float
    packets: int = 0
    bytes: int = 0
    protos: Counter[str] = field(default_factory=Counter)
    sni: set[str] = field(default_factory=set)
    http_hosts: set[str] = field(default_factory=set)
    http_methods: Counter[str] = field(default_factory=Counter)
    http_status: Counter[str] = field(default_factory=Counter)
    alpn_offered: list[str] = field(default_factory=list)
    alpn_selected: str | None = None
    tls_offered: list[str] = field(default_factory=list)
    tls_negotiated: int | None = None
    tls_alerts: int = 0
    quic_versions: set[str] = field(default_factory=set)
    syn: bool = False
    synack: bool = False
    rst: int = 0
    fin: int = 0
    retrans: int = 0
    fast_retrans: int = 0
    lost: int = 0
    dupack: int = 0
    initial_rtt: float | None = None
    ack_rtts: list[float] = field(default_factory=list)
    stun: list[StunMsg] = field(default_factory=list)
    rtp_ssrcs: set[str] = field(default_factory=set)
    rtp_pts: set[str] = field(default_factory=set)
    rtp_packets: int = 0
    rtcp_packets: int = 0
    dtls_handshake: bool = False
    dns_names: set[str] = field(default_factory=set)  # in-scope names only
    notable: list[dict[str, Any]] = field(default_factory=list)
    # set during attribution
    attribution: str | None = None
    scope_host: str | None = None
    webrtc: dict[str, Any] = field(default_factory=dict)

    @property
    def is_webrtc(self) -> bool:
        return bool(self.stun) or self.dtls_handshake or self.rtp_packets > 0

    @property
    def app_protocol(self) -> str:
        p = self.protos
        if p["quic"]:
            return "quic"
        if p["tls"]:
            return "tls"
        if p["http"]:
            return "http"
        if p["dns"]:
            return "dns"
        if self.stun and any(m.method in TURN_METHODS for m in self.stun):
            return "turn"
        if self.rtp_packets or self.dtls_handshake:
            return "webrtc_media"
        if self.stun:
            return "stun"
        return self.transport

    def notable_add(self, row: dict[str, Any]) -> None:
        if len(self.notable) < MAX_NOTABLE_PER_FLOW:
            self.notable.append(row)


@dataclass
class DnsRecord:
    ts: float
    name: str
    qtype: int | None
    resolver: str
    transport: str
    response: bool
    rcode: int | None
    answers: list[str]


@dataclass
class Result:
    flows: list[Flow]
    dns: list[DnsRecord]
    observations: list[Obs]
    summary: dict[str, Any]
    packets: list[dict[str, Any]]


def _addr(p: Packet) -> tuple[str, str] | None:
    if p.first("ip.src"):
        return p.first("ip.src"), p.first("ip.dst")
    if p.first("ipv6.src"):
        return p.first("ipv6.src"), p.first("ipv6.dst")
    return None


def _ports(p: Packet) -> tuple[str, int | None, int | None]:
    if p.first("tcp.srcport"):
        return "tcp", p.num("tcp.srcport"), p.num("tcp.dstport")
    if p.first("udp.srcport"):
        return "udp", p.num("udp.srcport"), p.num("udp.dstport")
    return "other", None, None


def _stun_messages(p: Packet) -> list[StunMsg]:
    types = p.all("stun.type")
    if not types:
        return []
    out = []
    att_types = [int(t, 16) for t in p.all("stun.att.type") if t.startswith("0x")]
    fams = p.all("stun.att.family")
    v4, v6, ports = p.all("stun.att.ipv4"), p.all("stun.att.ipv6"), p.all("stun.att.port")
    addrs: dict[str, list[str]] = {}
    for t in att_types:
        kind = ADDRESS_ATTRS.get(t)
        if kind is None or not fams:
            continue
        fam = fams.pop(0)
        ip = (v6.pop(0) if v6 else "") if fam in ("0x02", "2") else (v4.pop(0) if v4 else "")
        port = ports.pop(0) if ports else ""
        if ip:
            addrs.setdefault(kind, []).append(f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}")
    for raw in types[:1]:  # one STUN message per datagram (ChannelData/TCP framing aside)
        v = int(raw, 16)
        method = ((v & 0x3E00) >> 2) | ((v & 0x00E0) >> 1) | (v & 0x000F)
        cls = ((v & 0x0100) >> 7) | ((v & 0x0010) >> 4)
        err = None
        if p.first("stun.att.error.class"):
            err = (p.num("stun.att.error.class") or 0) * 100 + (p.num("stun.att.error") or 0)
        out.append(StunMsg(STUN_METHODS.get(method, f"0x{method:03x}"), STUN_CLASSES[cls], addrs,
                           p.num("stun.att.lifetime"), err, p.first("stun.att.username") or None,
                           p.first("stun.att.software") or None, p.num("stun.att.transp")))
    return out


def _orient(transport: str, src: str, sport: int | None, dst: str, dport: int | None,
            p: Packet) -> tuple[str, int | None, str, int | None]:
    """(client, client_port, server, server_port) for the first packet seen of a flow."""
    if transport == "tcp" and p.flag("tcp.flags.syn"):
        return (dst, dport, src, sport) if p.flag("tcp.flags.ack") else (src, sport, dst, dport)
    if sport in WELL_KNOWN_SERVER_PORTS and dport not in WELL_KNOWN_SERVER_PORTS:
        return dst, dport, src, sport
    return src, sport, dst, dport


class Analyzer:
    def __init__(self, ctx: Context) -> None:
        self.ctx = ctx
        self.flows: dict[tuple[Any, ...], Flow] = {}
        self.dns: list[DnsRecord] = []
        self.dns_out_of_scope = 0
        self.ip_hosts = dict(ctx.ip_hosts)  # grows with in-scope DNS answers in the capture
        self.packets = 0
        self.non_ip = 0
        self.first_ts: float | None = None
        self.last_ts: float | None = None

    # ------------------------------------------------------------------ ingest
    def feed(self, p: Packet) -> None:
        self.packets += 1
        ts = p.real("frame.time_epoch") or 0.0
        self.first_ts = ts if self.first_ts is None else min(self.first_ts, ts)
        self.last_ts = ts if self.last_ts is None else max(self.last_ts, ts)
        addr = _addr(p)
        if addr is None:
            self.non_ip += 1
            return
        src, dst = addr
        transport, sport, dport = _ports(p)
        if transport == "other":
            self.non_ip += 1
            return
        a, b = (src, sport), (dst, dport)
        key = (transport, *(a + b if a <= b else b + a))
        f = self.flows.get(key)
        if f is None:
            c, cp, s, sp = _orient(transport, src, sport, dst, dport, p)
            f = self.flows[key] = Flow(transport, c, cp, s, sp, ts, ts)
        length = p.num("frame.len") or 0
        f.packets += 1
        f.bytes += length
        f.last_ts = max(f.last_ts, ts)
        protos = set(p.first("frame.protocols").split(":"))
        frame = p.num("frame.number") or 0
        base = {"frame_no": frame, "ts": ts, "src": src, "dst": dst, "length": length}
        if transport == "tcp":
            self._tcp(f, p, base)
        if "dns" in protos:
            self._dns(f, p, ts, src, dst, transport, base)
        if "tls" in protos or "quic" in protos:
            self._tls(f, p, protos, base)
        if "http" in protos:
            self._http(f, p, base)
        if "stun" in protos:
            for m in _stun_messages(p):
                f.stun.append(m)
                f.protos["stun"] += 1
                f.notable_add({**base, "protocol": "TURN" if m.method in TURN_METHODS else "STUN",
                               "info": {"message": f"{m.method} {m.cls}",
                                        **({"error": m.error} if m.error else {}),
                                        **({"lifetime": m.lifetime} if m.lifetime else {}),
                                        **({k: v for k, v in m.addresses.items()
                                            if k in ("xor_mapped", "relayed", "mapped")}),
                                        "username_present": m.username is not None}})
        if "dtls" in protos:
            f.protos["dtls"] += 1
            if p.first("dtls.handshake.type"):
                f.dtls_handshake = True
                f.notable_add({**base, "protocol": "DTLS",
                               "info": {"handshake": p.all("dtls.handshake.type"),
                                        "record_version": p.first("dtls.record.version")}})
        if "rtp" in protos:
            ssrc = p.first("rtp.ssrc")
            if ssrc and ssrc not in f.rtp_ssrcs:
                f.notable_add({**base, "protocol": "SRTP",
                               "info": {"first_packet_of_ssrc": ssrc,
                                        "payload_type": p.first("rtp.p_type"),
                                        "payload": "encrypted (SRTP); not decoded"}})
            f.rtp_packets += 1
            f.rtp_ssrcs.add(ssrc)
            f.rtp_pts.add(p.first("rtp.p_type"))
        if "rtcp" in protos:
            f.rtcp_packets += 1

    def _tcp(self, f: Flow, p: Packet, base: dict[str, Any]) -> None:
        syn, ack = p.flag("tcp.flags.syn"), p.flag("tcp.flags.ack")
        flags = []
        if syn and not ack:
            f.syn = True
            flags.append("SYN")
        elif syn and ack:
            f.synack = True
            flags.append("SYN-ACK")
        if p.flag("tcp.flags.reset"):
            f.rst += 1
            flags.append("RST")
        if p.flag("tcp.flags.fin"):
            f.fin += 1
            flags.append("FIN")
        if p.first("tcp.analysis.retransmission"):
            f.retrans += 1
            flags.append("retransmission")
        if p.first("tcp.analysis.fast_retransmission"):
            f.fast_retrans += 1
        if p.first("tcp.analysis.lost_segment"):
            f.lost += 1
            flags.append("previous segment not captured")
        if p.first("tcp.analysis.duplicate_ack"):
            f.dupack += 1
        irtt = p.real("tcp.analysis.initial_rtt")
        if irtt is not None:
            f.initial_rtt = irtt
        rtt = p.real("tcp.analysis.ack_rtt")
        if rtt is not None and len(f.ack_rtts) < MAX_RTT_SAMPLES:
            f.ack_rtts.append(rtt)
        if flags:
            f.notable_add({**base, "protocol": "TCP", "info": {"flags": flags}})

    def _dns(self, f: Flow, p: Packet, ts: float, src: str, dst: str, transport: str,
             base: dict[str, Any]) -> None:
        f.protos["dns"] += 1
        response = p.flag("dns.flags.response")
        resolver = src if response else dst
        answers = p.all("dns.a") + p.all("dns.aaaa")
        for name in p.all("dns.qry.name"):
            n = name.lower().rstrip(".")
            if not self.ctx.guard.covers_host(n):
                self.dns_out_of_scope += 1
                continue
            rec = DnsRecord(ts, n, p.num("dns.qry.type"), resolver, transport, response,
                            p.num("dns.flags.rcode") if response else None, answers)
            self.dns.append(rec)
            f.dns_names.add(n)
            if response:
                for a in answers:
                    ip = parse_ip(a)
                    if ip is not None:
                        self.ip_hosts.setdefault(str(ip), n)
            f.notable_add({**base, "protocol": "DNS",
                           "info": {"dns": "response" if response else "query", "name": n,
                                    "type": rec.qtype, "rcode": rec.rcode,
                                    "answers": answers if response else []}})

    def _tls(self, f: Flow, p: Packet, protos: set[str], base: dict[str, Any]) -> None:
        if "quic" in protos:
            f.protos["quic"] += 1
            for v in p.all("quic.version"):
                f.quic_versions.add(v)
        else:
            f.protos["tls"] += 1
        if p.first("tls.alert_message.desc"):
            f.tls_alerts += 1
        types = p.all("tls.handshake.type")
        if "1" in types:  # ClientHello
            f.sni.update(s.lower() for s in p.all("tls.handshake.extensions_server_name"))
            alpn = p.all("tls.handshake.extensions_alpn_str")
            f.alpn_offered = alpn or f.alpn_offered
            offered = [TLS_NAMES.get(int(v, 16), v) for v in
                       p.all("tls.handshake.extensions.supported_version") if v.startswith("0x")]
            f.tls_offered = offered or [TLS_NAMES.get(int(v, 16), v) for v in
                                        p.all("tls.handshake.version")[:1] if v.startswith("0x")]
            f.notable_add({**base, "protocol": "QUIC" if "quic" in protos else "TLS",
                           "info": {"handshake": "ClientHello",
                                    "sni": sorted(f.sni), "alpn": alpn, "versions": offered}})
        if "2" in types:  # ServerHello
            idx = types.index("2")
            sv = p.all("tls.handshake.extensions.supported_version")
            hv = p.all("tls.handshake.version")
            chosen = sv[-1] if sv and "1" not in types else (hv[idx] if idx < len(hv) else "")
            if chosen.startswith("0x"):
                f.tls_negotiated = int(chosen, 16)
            alpn = p.all("tls.handshake.extensions_alpn_str")
            if alpn:
                f.alpn_selected = alpn[0]
            f.notable_add({**base, "protocol": "TLS",
                           "info": {"handshake": "ServerHello",
                                    "version": TLS_NAMES.get(f.tls_negotiated or 0),
                                    "alpn": f.alpn_selected,
                                    "note": "TLS 1.3 hides the selected ALPN and certificate "
                                            "inside the encrypted handshake"
                                            if f.tls_negotiated == 0x0304 else None}})

    def _http(self, f: Flow, p: Packet, base: dict[str, Any]) -> None:
        f.protos["http"] += 1
        method, host, code = (p.first("http.request.method"), p.first("http.host").lower(),
                              p.first("http.response.code"))
        if method:
            f.http_methods[method] += 1
        if host:
            f.http_hosts.add(host.split(":")[0])
        if code:
            f.http_status[code] += 1
        f.notable_add({**base, "protocol": "HTTP",
                       "info": {"method": method or None, "host": host or None,
                                "status": code or None,
                                "note": "request target not stored (may contain tokens)"}})

    # ------------------------------------------------------------------ attribution
    def _attribute(self, f: Flow) -> None:
        guard = self.ctx.guard
        names = f.sni | f.http_hosts
        if names:
            hit = sorted(n for n in names if guard.covers_host(n))
            if hit:
                f.attribution, f.scope_host = "in_scope", hit[0]
                return
        elif f.dns_names:
            f.attribution, f.scope_host = "in_scope", sorted(f.dns_names)[0]
            return
        else:
            for ip in (f.server, f.client):
                host = self.ip_hosts.get(str(parse_ip(ip) or ip))
                if host:
                    f.attribution, f.scope_host = "in_scope", host
                    return
        if f.is_webrtc or f.transport == "udp":
            match = self._match_candidates(f)
            if match:
                f.attribution = "webrtc_session"
                f.webrtc["sessions"] = match
                return
        if f.is_webrtc:
            f.attribution = "webrtc_unattributed"
            return
        f.attribution = None

    def _match_candidates(self, f: Flow) -> list[dict[str, Any]]:
        ends = {(str(parse_ip(f.client) or f.client), f.client_port),
                (str(parse_ip(f.server) or f.server), f.server_port)}
        ips = {e[0] for e in ends}
        out: dict[tuple[str, str], dict[str, Any]] = {}
        for c in self.ctx.candidates:
            cip = str(parse_ip(c.address) or c.address)
            exact = (cip, c.port) in ends
            if exact or (cip in ips and f.is_webrtc):
                k = (c.session_id, c.side + c.candidate_type)
                out[k] = {"session_id": c.session_id, "session_label": c.session_label,
                          "candidate": f"{c.side} {c.candidate_type}", "exact_port": exact,
                          "selected_pair": c.selected}
        return list(out.values())

    # ------------------------------------------------------------------ results
    def finish(self, evidence_ids: list[str]) -> Result:
        for f in self.flows.values():
            self._attribute(f)
        kept = [f for f in self.flows.values() if f.attribution]
        dropped = [f for f in self.flows.values() if not f.attribution]
        relay_addrs = self._turn_relays(kept)
        for f in kept:
            # only ICE checks / DTLS / media describe a peer path (not STUN-server or TURN control)
            ice = any(m.method == "Binding" and m.username for m in f.stun)
            if f.rtp_packets or f.dtls_handshake or ice:
                self._media_path(f, relay_addrs)
        obs = self._observations(kept, evidence_ids)
        rows: list[dict[str, Any]] = []
        for f in sorted(kept, key=lambda x: x.first_ts):
            for r in f.notable:
                if len(rows) >= self.ctx.max_packet_rows:
                    break
                r["flow"] = f
                rows.append(r)
        span = (self.first_ts or 0, self.last_ts or 0)
        timeline = self._timeline(kept, span)
        oos = Counter(f.app_protocol for f in dropped)
        summary = {
            "packets_analysed": self.packets,
            "non_ip_packets": self.non_ip,
            "first_ts": _iso(self.first_ts), "last_ts": _iso(self.last_ts),
            "duration_s": round(span[1] - span[0], 3) if self.first_ts is not None else None,
            "flows": {"total": len(self.flows), "kept": len(kept),
                      "by_attribution": dict(Counter(f.attribution for f in kept)),
                      "by_protocol": dict(Counter(f.app_protocol for f in kept))},
            "attributable_packets": sum(f.packets for f in kept),
            "attributable_bytes": sum(f.bytes for f in kept),
            "out_of_scope": {"flows": len(dropped), "packets": sum(f.packets for f in dropped),
                             "bytes": sum(f.bytes for f in dropped), "by_protocol": dict(oos),
                             "dns_queries": self.dns_out_of_scope,
                             "note": "counted only; addresses, names and contents are not stored"},
            "dns": {"in_scope_messages": len(self.dns),
                    "resolvers": sorted({d.resolver for d in self.dns})},
            "packet_rows": len(rows),
            "packet_rows_capped": len(rows) >= self.ctx.max_packet_rows,
            "timeline": timeline,
        }
        return Result(kept, self.dns, obs, summary, rows)

    def _timeline(self, kept: list[Flow], span: tuple[float, float]) -> dict[str, Any]:
        """Packets per time bucket for attributable flows (at most 120 buckets)."""
        if not kept or span[1] <= span[0]:
            return {"bucket_s": None, "series": []}
        width = max(0.05, (span[1] - span[0]) / 120)
        n = int((span[1] - span[0]) / width) + 1
        series = [0.0] * n
        for f in kept:
            # spread a flow's packets evenly over its lifetime: an aggregate, not per-packet truth
            a = int((f.first_ts - span[0]) / width)
            b = int((f.last_ts - span[0]) / width)
            per = f.packets / (b - a + 1)
            for i in range(a, min(b, n - 1) + 1):
                series[i] += per
        return {"bucket_s": width, "series": [round(x, 2) for x in series],
                "note": "attributable packets per bucket; each flow is spread evenly over its "
                        "lifetime"}

    def _turn_relays(self, flows: Iterable[Flow]) -> set[str]:
        out = set()
        for f in flows:
            for m in f.stun:
                if m.method in TURN_METHODS:
                    out.add(str(parse_ip(f.server) or f.server))
                for a in m.addresses.get("relayed", []):
                    out.add(a.rsplit(":", 1)[0].strip("[]"))
        for c in self.ctx.candidates:
            if c.candidate_type == "relay":
                out.add(str(parse_ip(c.address) or c.address))
        return out

    def _media_path(self, f: Flow, relays: set[str]) -> None:
        if self._is_device(f.client) and not self._is_device(f.server):
            peer = f.server
        elif self._is_device(f.server) and not self._is_device(f.client):
            peer = f.client
        else:
            peer = f.server
        peer_ip = str(parse_ip(peer) or peer)
        turn_methods = any(m.method in TURN_METHODS for m in f.stun)
        f.webrtc.update({
            "peer": peer_ip, "peer_class": classify_address(peer_ip),
            "path": "relayed" if (peer_ip in relays or turn_methods) else "direct",
            "ice_checks": sum(1 for m in f.stun if m.method == "Binding"),
            "dtls_handshake": f.dtls_handshake, "rtp_packets": f.rtp_packets,
            "rtcp_packets": f.rtcp_packets, "ssrcs": len(f.rtp_ssrcs - {""}),
        })

    def _is_device(self, ip: str) -> bool:
        cls = classify_address(ip)
        return cls in ("private", "loopback", "link_local", "ula", "cgnat")

    # ------------------------------------------------------------------ observations
    def _observations(self, flows: list[Flow], ev: list[str]) -> list[Obs]:
        out: list[Obs] = []
        who = self.ctx.observer

        def add(category: str, key: str, status: str, asset: str, detail: str,
                data: dict[str, Any], vis: list[str]) -> None:
            out.append(Obs(A, category, key, status, asset, detail, data, vis, ev,  # type: ignore[arg-type]
                           who))

        by_host: dict[tuple[str, int | None], list[Flow]] = {}
        for f in flows:
            if f.attribution == "in_scope" and f.scope_host:
                by_host.setdefault((f.scope_host, f.server_port), []).append(f)

        for (host, port), fs in sorted(by_host.items(), key=lambda kv: (kv[0][0], kv[0][1] or 0)):
            tls = [f for f in fs if f.tls_negotiated is not None or f.sni]
            quic = [f for f in fs if f.protos["quic"]]
            if tls:
                versions = sorted({f.tls_negotiated for f in tls if f.tls_negotiated})
                asset = f"tls://{host}:{port}"
                worst = min(versions) if versions else None
                vnames = [TLS_NAMES.get(v, hex(v)) for v in versions]
                if worst in OBSOLETE_TLS:
                    add("tls", "tls.protocol_version", "fail", asset,
                        f"Captured handshake negotiated {TLS_NAMES[worst]} with {host}.",
                        {"negotiated": vnames, "source": "packet_capture"}, ["network_path"])
                elif versions:
                    add("tls", "tls.protocol_version", "pass", asset,
                        f"Captured handshakes negotiated {', '.join(vnames)} with {host}.",
                        {"negotiated": vnames, "source": "packet_capture"}, ["network_path"])
                alpn_off = sorted({a for f in tls for a in f.alpn_offered})
                alpn_sel = sorted({f.alpn_selected for f in tls if f.alpn_selected})
                add("network", "capture.tls_metadata", "info", asset,
                    f"{len(tls)} TLS connection(s) to {host}: SNI sent in cleartext"
                    f"{' (no Encrypted Client Hello observed)' if any(f.sni for f in tls) else ''}"
                    f"; ALPN offered {', '.join(alpn_off) or 'none'}"
                    f"{'; selected ' + ', '.join(alpn_sel) if alpn_sel else ''}.",
                    {"connections": len(tls), "negotiated": vnames, "alpn_offered": alpn_off,
                     "alpn_selected": alpn_sel, "sni_visible": any(f.sni for f in tls),
                     "client_offered": sorted({v for f in tls for v in f.tls_offered}),
                     "note": "metadata only; application data is encrypted and not decoded"},
                    ["network_path"])
            if quic:
                add("network", "capture.http3_quic", "info", f"quic://{host}:{port}",
                    f"{len(quic)} QUIC connection(s) to {host} (HTTP/3 candidate); versions "
                    f"{', '.join(sorted({v for f in quic for v in f.quic_versions}))}. Only the "
                    "Initial packets' handshake metadata is readable.",
                    {"connections": len(quic),
                     "versions": sorted({v for f in quic for v in f.quic_versions}),
                     "alpn_offered": sorted({a for f in quic for a in f.alpn_offered})},
                    ["network_path"])
            http = [f for f in fs if f.protos["http"]]
            if http:
                codes: Counter[str] = Counter()
                for f in http:
                    codes.update(f.http_status)
                redirects_only = bool(codes) and set(codes) <= {"301", "302", "307", "308"}
                loopback = all(classify_address(f.server) == "loopback" for f in http)
                status = "info" if loopback else ("weak" if redirects_only else "fail")
                note = (" Loopback traffic does not leave this machine." if loopback else
                        " Only redirects were served over HTTP." if redirects_only else "")
                add("network", "capture.plaintext_http", status, f"http://{host}:{port}",
                    f"{sum(sum(f.http_methods.values()) for f in http)} unencrypted HTTP "
                    f"request(s) to {host}:{port} were captured; headers and bodies are readable "
                    f"by anyone on the network path.{note}",
                    {"requests": sum(sum(f.http_methods.values()) for f in http),
                     "status_codes": dict(codes), "methods": dict(sum(
                         (f.http_methods for f in http), Counter()))},
                    ["network_path"])
            tcp = [f for f in fs if f.transport == "tcp"]
            if tcp:
                out.append(self._tcp_quality(host, port, tcp, ev))

        self._dns_observations(add)
        self._webrtc_observations(flows, add)
        return out

    def _tcp_quality(self, host: str, port: int | None, fs: list[Flow], ev: list[str]) -> Obs:
        pk = sum(f.packets for f in fs)
        rt = sum(f.retrans for f in fs)
        rtts = sorted(x for f in fs for x in f.ack_rtts)
        irtt = [f.initial_rtt for f in fs if f.initial_rtt is not None]
        unanswered = sum(1 for f in fs if f.syn and not f.synack)
        resets = sum(f.rst for f in fs)
        ratio = rt / pk if pk else 0.0
        status = "weak" if (pk >= 50 and ratio > 0.02) or unanswered else "info"
        data = {"connections": len(fs), "packets": pk, "retransmissions": rt,
                "retransmission_ratio": round(ratio, 4),
                "lost_segments": sum(f.lost for f in fs), "duplicate_acks": sum(f.dupack for f in fs),
                "resets": resets, "unanswered_syn": unanswered,
                "handshake_rtt_ms_median": round(statistics.median(irtt) * 1000, 2) if irtt else None,
                "ack_rtt_ms_p50": round(rtts[len(rtts) // 2] * 1000, 2) if rtts else None,
                "ack_rtt_ms_p95": round(rtts[int(len(rtts) * 0.95)] * 1000, 2) if rtts else None}
        detail = (f"{len(fs)} TCP connection(s) to {host}:{port}: {rt} retransmission(s) in {pk} "
                  f"packets ({ratio:.1%})"
                  + (f", {unanswered} connection attempt(s) without a reply" if unanswered else "")
                  + (f", handshake RTT ≈ {data['handshake_rtt_ms_median']} ms"
                     if data["handshake_rtt_ms_median"] is not None else "") + ".")
        return Obs(A, "network", "capture.tcp_quality", status,  # type: ignore[arg-type]
                   f"tcp://{host}:{port}", detail, data, ["local_device"], ev, self.ctx.observer)

    def _dns_observations(self, add: Any) -> None:
        by_name: dict[str, list[DnsRecord]] = {}
        for d in self.dns:
            by_name.setdefault(d.name, []).append(d)
        conf = set(self.ctx.configured_resolvers or [])
        for name, recs in sorted(by_name.items()):
            resolvers = sorted({r.resolver for r in recs})
            answers: dict[str, set[str]] = {}
            for r in recs:
                if r.response:
                    answers.setdefault(r.resolver, set()).update(r.answers)
            failures = sorted({r.rcode for r in recs if r.response and r.rcode})
            add("privacy", "capture.dns_plaintext", "exposure", f"dns:{name}",
                f"{name} was resolved over unencrypted DNS via {', '.join(resolvers)}; the "
                "resolver and anyone on the network path can see that this device looked it up.",
                {"resolvers": resolvers, "messages": len(recs),
                 "answers": {k: sorted(v) for k, v in answers.items()},
                 "failures_rcode": failures}, ["dns_resolver", "network_path"])
            stub = any(classify_address(r) == "loopback" for r in conf)
            if self.ctx.configured_resolvers is not None and not stub:
                unexpected = [r for r in resolvers if r not in conf]
                if unexpected:
                    add("privacy", "capture.dns_unexpected_resolver", "weak", f"dns:{name}",
                        f"Queries for {name} went to {', '.join(unexpected)}, which is not among "
                        f"the resolvers the device's agent reported "
                        f"({', '.join(sorted(conf)) or 'none'}). This can indicate a DNS leak "
                        "around a VPN or an application-level resolver.",
                        {"unexpected": unexpected, "configured": sorted(conf)},
                        ["dns_resolver", "network_path"])
            if len({frozenset(v) for v in answers.values()}) > 1:
                add("network", "capture.dns_inconsistent", "info", f"dns:{name}",
                    f"Resolvers returned different answers for {name} (common with CDNs/geo-DNS).",
                    {"answers": {k: sorted(v) for k, v in answers.items()}}, ["local_device"])

    def _webrtc_observations(self, flows: list[Flow], add: Any) -> None:
        who = self.ctx.observer or "controller"
        for f in flows:
            for m in f.stun:
                if m.method == "Binding" and m.cls == "success" and m.addresses.get("xor_mapped") \
                        and not f.rtp_packets and not f.dtls_handshake \
                        and not any(x.username for x in f.stun):
                    mapped = m.addresses["xor_mapped"][0]
                    add("webrtc", "capture.stun_reflexive_address", "info",
                        f"stun://{f.server}:{f.server_port}",
                        f"The STUN server {f.server}:{f.server_port} reported this device's "
                        f"public (server-reflexive) address as {mask_ip(mapped.rsplit(':', 1)[0])}"
                        "; the STUN server necessarily learns it.",
                        {"server": f"{f.server}:{f.server_port}", "mapped": mapped},
                        ["stun_turn", "network_path"])
                    break
            allocs = [m for m in f.stun if m.method == "Allocate"]
            if allocs:
                ok = [m for m in allocs if m.cls == "success"]
                users = {m.username for m in allocs if m.username}
                data: dict[str, Any] = {"server": f"{f.server}:{f.server_port}", "requests": len(
                    [m for m in allocs if m.cls == "request"]),
                    "challenged_401": any(m.error == 401 for m in allocs),
                    "succeeded": bool(ok),
                    "relayed": [a for m in ok for a in m.addresses.get("relayed", [])],
                    "lifetime_s": next((m.lifetime for m in ok if m.lifetime), None),
                    "requested_transport": next((m.transport for m in allocs if m.transport),
                                                None)}
                add("webrtc", "capture.turn_allocation", "info",
                    f"turn://{f.server}:{f.server_port}",
                    f"TURN allocation {'succeeded' if ok else 'attempted'} on "
                    f"{f.server}:{f.server_port}"
                    + (f"; relayed address {data['relayed'][0]}" if data["relayed"] else "")
                    + (f"; lifetime {data['lifetime_s']} s" if data["lifetime_s"] else "") + ".",
                    data, ["stun_turn", "network_path"])
                rest = [u for u in users if TURN_REST_USER.match(u)]
                if rest:
                    ident = TURN_REST_USER.match(rest[0]).group(2)  # type: ignore[union-attr]
                    add("privacy", "capture.turn_username_identifier", "exposure",
                        f"turn://{f.server}:{f.server_port}",
                        "TURN requests carry a cleartext USERNAME in the time-limited REST form "
                        "'<expiry>:<id>'. If <id> is a stable user identifier, the TURN operator "
                        "and anyone on the network path can link the user's sessions. The value "
                        "itself is not stored here.",
                        {"format": "expiry:identifier", "identifier_length": len(ident),
                         "identifier_charset": "digits" if ident.isdigit() else
                         "alphanumeric" if ident.replace("-", "").replace("_", "").isalnum()
                         else "mixed", "distinct_usernames": len(users)},
                        ["stun_turn", "network_path"])
            if "path" not in f.webrtc:  # no ICE checks / DTLS / media on this flow
                continue
            w = f.webrtc
            sessions = w.get("sessions") or []
            corr = (" Correlated with recorded WebRTC session(s): "
                    + ", ".join(s["session_label"] for s in sessions) + "." if sessions else
                    " Not matched to a recorded WebRTC session, so it may belong to any WebRTC "
                    "application on the device.")
            add("webrtc", "capture.webrtc_media_path", "info",
                f"capture:{who}:{w['path']}:{mask_ip(w['peer'])}",
                f"{'Relayed' if w['path'] == 'relayed' else 'Direct'} WebRTC transport observed "
                f"on the wire with {mask_ip(w['peer'])} ({w['peer_class']}): {w['ice_checks']} "
                f"ICE check(s), DTLS handshake {'seen' if w['dtls_handshake'] else 'not seen'}, "
                f"{w['rtp_packets']} SRTP packet(s), payload encrypted.{corr}",
                {**w, "peer_masked": mask_ip(w["peer"])}, ["local_device", "network_path"])
            if w["path"] == "direct" and w["peer_class"] in EXPOSING and w["rtp_packets"]:
                add("privacy", "capture.peer_address_on_wire", "exposure",
                    f"capture:{who}:webrtc-direct-media",
                    f"Media packets were exchanged directly with {mask_ip(w['peer'])} "
                    f"({w['peer_class']}), not through a TURN relay. Each side of a direct path "
                    "sees the other's transport address." + corr,
                    {**w, "peer_masked": mask_ip(w["peer"])},
                    ["local_device", "remote_peer", "network_path"])


def _iso(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts, UTC).isoformat() if ts is not None else None


def to_dt(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, UTC)
