"""ICE candidate parsing and address classification."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from typing import Any

_CAND = re.compile(
    r"^(?:a=)?candidate:(?P<foundation>\S+)\s+(?P<component>\d+)\s+(?P<transport>\S+)\s+"
    r"(?P<priority>\d+)\s+(?P<address>\S+)\s+(?P<port>\d+)\s+typ\s+(?P<type>\S+)(?P<rest>.*)$",
    re.IGNORECASE,
)
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
# Documentation ranges never appear on real networks; treat them as public so fixtures can
# model public addresses without using anyone's real IP.
_DOC = [ipaddress.ip_network(n) for n in
        ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def classify_address(addr: str | None) -> str:
    """Return public | private | cgnat | link_local | loopback | mdns | ula | unspecified | unknown."""
    if not addr:
        return "unknown"
    a = addr.strip("[]")
    if a.lower().endswith(".local"):
        return "mdns"
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return "unknown"
    if ip.is_unspecified:
        return "unspecified"
    if any(ip in net for net in _DOC):
        return "public"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT:
        return "cgnat"
    if isinstance(ip, ipaddress.IPv6Address) and ip in ipaddress.ip_network("fc00::/7"):
        return "ula"
    if ip.is_private:
        return "private"
    if ip.is_global:
        return "public"
    return "unknown"


def ipv6_is_eui64(addr: str | None) -> bool:
    """True if an IPv6 interface identifier is derived from a MAC address (ff:fe in the middle)."""
    if not addr:
        return False
    try:
        ip = ipaddress.ip_address(addr.strip("[]"))
    except ValueError:
        return False
    if not isinstance(ip, ipaddress.IPv6Address):
        return False
    b = ip.packed
    return b[11] == 0xFF and b[12] == 0xFE


@dataclass
class Candidate:
    side: str  # local | remote
    candidate_type: str  # host | srflx | prflx | relay
    protocol: str | None
    address: str | None
    port: int | None
    stats_id: str | None = None
    related_address: str | None = None
    related_port: int | None = None
    relay_protocol: str | None = None
    network_type: str | None = None
    url: str | None = None
    address_class: str = field(init=False)
    eui64: bool = field(init=False)

    def __post_init__(self) -> None:
        self.candidate_type = (self.candidate_type or "").lower()
        self.address_class = classify_address(self.address)
        self.eui64 = ipv6_is_eui64(self.address)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_candidate_line(line: str, side: str) -> Candidate | None:
    m = _CAND.match(line.strip())
    if not m:
        return None
    rest = m.group("rest").split()
    extras: dict[str, str] = {}
    for i in range(0, len(rest) - 1, 2):
        extras[rest[i].lower()] = rest[i + 1]
    rport = extras.get("rport")
    return Candidate(
        side=side,
        candidate_type=m.group("type"),
        protocol=m.group("transport").lower(),
        address=m.group("address"),
        port=int(m.group("port")),
        related_address=extras.get("raddr"),
        related_port=int(rport) if rport and rport.isdigit() else None,
    )


def visibility_for(c: Candidate, signaled: bool) -> list[str]:
    """Who can see this candidate's address.

    * Any candidate that is signaled reaches the signaling (application) server and the
      remote peer.
    * srflx addresses are, by definition, what the STUN server observed.
    * relay candidates are allocated on, and therefore known to, the TURN server; the TURN
      server also sees the client's public address used to reach it.
    * prflx candidates are learned from connectivity checks — the peer saw them on the wire.
    """
    vis = {"local_device"} if c.side == "local" else set()
    if c.side == "remote":
        vis.add("local_device")  # this device received the remote party's candidate
    if signaled or c.side == "remote":
        vis.update({"application_server", "remote_peer"})
    if c.candidate_type == "srflx":
        vis.add("stun_turn")
    if c.candidate_type == "relay":
        vis.add("stun_turn")
    if c.candidate_type == "prflx":
        vis.add("remote_peer")
    return sorted(vis)
