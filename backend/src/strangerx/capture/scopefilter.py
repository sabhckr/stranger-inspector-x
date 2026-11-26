"""Capture scope: which hosts a live capture may record, and the BPF filter that enforces it.

A capture never records a whole interface. The filter is assembled here from IP addresses that
were validated with :mod:`ipaddress` (never from operator-supplied filter text):

* the resolved addresses of in-scope hosts (targets and exact authorization patterns),
* optionally the addresses of a recorded WebRTC session's candidates (the peer / TURN relay),
* optionally plaintext DNS (port 53) and STUN messages (magic cookie match) — both opt-in,
  because they may include traffic of other applications on the same device.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from strangerx.core.errors import ScopeViolation, ValidationFailed
from strangerx.core.scope import ScopeGuard
from strangerx.db.models import (
    Endpoint,
    IceCandidate,
    ScopeAuthorization,
    Target,
    WebRTCSession,
)

IP = ipaddress.IPv4Address | ipaddress.IPv6Address
MAX_FILTER_ADDRESSES = 64
STUN_COOKIE = "0x2112a442"
Resolver = Callable[[str], list[str]]


def target_host(url: str) -> str | None:
    """Host of a target URL, including scheme-only forms such as ``turn:relay.example:3478``."""
    if "://" in url:
        return urlsplit(url).hostname
    rest = url.split(":", 1)[1] if ":" in url else url
    rest = rest.split("?", 1)[0]
    if rest.startswith("["):
        return rest[1:rest.index("]")] if "]" in rest else None
    return rest.rsplit(":", 1)[0] if rest.count(":") == 1 else rest or None


def concrete_scope_hosts(session: Session, project_id: str, guard: ScopeGuard) -> list[str]:
    """Exact host names/IPs that are in scope now (wildcards cannot be resolved up front)."""
    hosts: list[str] = []
    for t in session.scalars(select(Target).where(Target.project_id == project_id)):
        h = target_host(t.base_url)
        if h:
            hosts.append(h.lower())
    for a in session.scalars(select(ScopeAuthorization).where(
            ScopeAuthorization.project_id == project_id)):
        hosts += [p for p in a.host_patterns if not p.startswith("*.")]
    return [h for h in dict.fromkeys(hosts) if guard.covers_host(h)]


def system_resolver(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return []
    return list(dict.fromkeys(str(i[4][0]).split("%")[0] for i in infos))


def parse_ip(value: str) -> IP | None:
    try:
        return ipaddress.ip_address(value.strip("[]").split("%")[0])
    except ValueError:
        return None


@dataclass
class CapturePlan:
    hosts: dict[str, list[str]] = field(default_factory=dict)  # host -> resolved addresses
    unresolved: list[str] = field(default_factory=list)
    wildcards: list[str] = field(default_factory=list)
    peer_addresses: list[str] = field(default_factory=list)  # from a WebRTC session
    include_dns: bool = False
    include_stun: bool = False
    bpf: str = ""

    def addresses(self) -> list[IP]:
        out: dict[str, IP] = {}
        for value in [a for v in self.hosts.values() for a in v] + self.peer_addresses:
            ip = parse_ip(value)
            if ip is not None:
                out[str(ip)] = ip
        return list(out.values())

    def to_dict(self) -> dict[str, Any]:
        return {"hosts": self.hosts, "unresolved": self.unresolved, "wildcards": self.wildcards,
                "peer_addresses": self.peer_addresses, "include_dns": self.include_dns,
                "include_stun": self.include_stun, "filter": self.bpf}


def webrtc_session_addresses(session: Session, project_id: str, session_id: str) -> list[str]:
    """Addresses of a recorded WebRTC session's remote and relay candidates."""
    ws = session.get(WebRTCSession, session_id)
    if ws is None:
        raise ValidationFailed(f"WebRTC session {session_id} not found")
    if ws.endpoint_id:
        ep = session.get(Endpoint, ws.endpoint_id)
        if ep is not None and ep.project_id not in (None, project_id):
            raise ScopeViolation("that WebRTC session belongs to another project's device")
    out = []
    for c in session.scalars(select(IceCandidate).where(IceCandidate.session_id == session_id)):
        if c.side == "remote" or c.candidate_type == "relay":
            ip = parse_ip(c.address or "")
            if ip is not None and not ip.is_unspecified:
                out.append(str(ip))
    return list(dict.fromkeys(out))


def plan_capture(session: Session, project_id: str, guard: ScopeGuard, *,
                 hosts: Iterable[str] | None, include_dns: bool, include_stun: bool,
                 webrtc_session_id: str | None, resolver: Resolver = system_resolver,
                 strict: bool = True) -> CapturePlan:
    """Resolve the hosts and build the filter. ``strict=False`` (previews) returns an empty
    filter instead of raising when nothing resolved."""
    available = concrete_scope_hosts(session, project_id, guard)
    chosen = [h.strip().lower() for h in hosts] if hosts else available
    for h in chosen:
        if not guard.covers_host(h):
            raise ScopeViolation(f"host {h} is not covered by an active authorization",
                                 hint="captures may only record traffic to in-scope hosts")
    plan = CapturePlan(include_dns=include_dns, include_stun=include_stun)
    plan.wildcards = sorted({p for a in session.scalars(select(ScopeAuthorization).where(
        ScopeAuthorization.project_id == project_id, ScopeAuthorization.revoked_at.is_(None)))
        for p in a.host_patterns if p.startswith("*.")})
    for h in dict.fromkeys(chosen):
        ip = parse_ip(h)
        addrs = [str(ip)] if ip else resolver(h)
        if h == "localhost" and not addrs:
            addrs = ["127.0.0.1", "::1"]
        if addrs:
            plan.hosts[h] = addrs
        else:
            plan.unresolved.append(h)
    if webrtc_session_id:
        plan.peer_addresses = webrtc_session_addresses(session, project_id, webrtc_session_id)
    if strict or plan.addresses() or include_dns or include_stun:
        plan.bpf = build_bpf(plan.addresses(), include_dns=include_dns, include_stun=include_stun)
    return plan


def build_bpf(addresses: list[IP], *, include_dns: bool, include_stun: bool) -> str:
    if len(addresses) > MAX_FILTER_ADDRESSES:
        raise ValidationFailed(f"{len(addresses)} addresses exceed the limit of "
                               f"{MAX_FILTER_ADDRESSES} per capture",
                               hint="select fewer hosts for this capture")
    parts = [f"host {ip}" for ip in addresses]
    if include_dns:
        parts.append("port 53")
    if include_stun:
        # STUN magic cookie at UDP payload offset 4. libpcap cannot index udp[] for IPv6, so the
        # IPv6 form uses the fixed 40-byte header offset (no extension headers).
        parts.append(f"(udp and udp[12:4] = {STUN_COOKIE})")
        parts.append(f"(ip6 and ip6[6] = 17 and ip6[52:4] = {STUN_COOKIE})")
    if not parts:
        raise ValidationFailed("nothing to capture: no in-scope host resolved",
                               hint="add a target with a resolvable host, or check DNS")
    return " or ".join(parts)


def display_filter(addresses: list[IP], *, include_dns: bool, include_stun: bool) -> str:
    """The same scope as :func:`build_bpf`, as a Wireshark display filter (post-capture check)."""
    parts = [f"{'ipv6' if ip.version == 6 else 'ip'}.addr == {ip}" for ip in addresses]
    if include_dns:
        parts.append("udp.port == 53 || tcp.port == 53")
    if include_stun:
        parts.append("(udp && stun)")
    if not parts:
        raise ValidationFailed("nothing to keep: the capture plan has no addresses")
    return " || ".join(parts)


def plan_from_request(request: dict[str, Any]) -> CapturePlan:
    return CapturePlan(hosts=request.get("hosts") or {},
                       peer_addresses=request.get("peer_addresses") or [],
                       include_dns=bool(request.get("include_dns")),
                       include_stun=bool(request.get("include_stun")),
                       bpf=request.get("filter") or "")


def ip_to_scope_host(plan_hosts: dict[str, list[str]]) -> dict[str, str]:
    return {str(parse_ip(a)): h for h, addrs in plan_hosts.items() for a in addrs if parse_ip(a)}


__all__ = ["CapturePlan", "build_bpf", "concrete_scope_hosts", "plan_capture",
           "system_resolver", "target_host"]
