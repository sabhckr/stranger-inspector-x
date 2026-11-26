"""The documented, approved diagnostic operations an agent can perform.

This list is the complete agent API. There is no generic command execution: each operation is
implemented by fixed code in the agent, takes only the validated parameters below, and can be
disabled by the device owner. Anything not listed here is rejected by both sides.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from strangerx.core.errors import ScopeViolation, ValidationFailed
from strangerx.core.scope import Intrusiveness, ScopeGuard


@dataclass(frozen=True)
class OpSpec:
    name: str
    title: str
    description: str
    collects: str
    visibility: list[str]
    params: dict[str, str] = field(default_factory=dict)
    network: str = "none"  # what traffic the op itself generates


OPS: dict[str, OpSpec] = {o.name: o for o in [
    OpSpec("system.info", "System information",
           "Operating system, version and architecture, agent version, hostname.",
           "OS name/version, CPU architecture, hostname.", ["local_device"]),
    OpSpec("net.interfaces", "Network interfaces",
           "Interfaces with their IPv4/IPv6 addresses and up/down state. MAC addresses are "
           "reduced to the vendor prefix (OUI).",
           "Interface names, addresses, netmasks, MTU, vendor prefix.", ["local_device"]),
    OpSpec("net.routes", "Default gateway",
           "The default route(s) and the interface they use.",
           "Default gateway address and interface per address family.", ["local_device"]),
    OpSpec("net.dns", "DNS resolvers",
           "Configured resolvers and, optionally, how in-scope target hosts resolve from this "
           "device and how long it takes.",
           "Resolver addresses; A/AAAA answers and lookup time for in-scope hosts.",
           ["local_device", "network_path"], {"hosts": "list of in-scope host names (≤10)"},
           "DNS queries for the listed in-scope hosts, through the device's own resolver."),
    OpSpec("net.public_ip", "Public IP",
           "The address the controller saw this agent connect from, plus answers from IP-echo "
           "services the device owner approved (none by default). ISP/ASN values are registry "
           "estimates; an IP address is never a physical location.",
           "Public IP as seen by the controller / approved echo services; ASN and organisation "
           "estimates if the service provides them.",
           ["application_server", "remote_peer", "stun_turn"], {},
           "One HTTPS request to each echo service the device owner approved."),
    OpSpec("net.nat", "NAT behaviour",
           "Compares local addresses with the public address and, with STUN servers the device "
           "owner approved (none by default), whether the NAT mapping depends on the destination.",
           "Address classes (private/CGNAT/public), mapped addresses from approved STUN servers.",
           ["local_device", "stun_turn", "remote_peer"], {},
           "STUN binding requests (UDP) to approved servers only."),
    OpSpec("net.latency", "Latency to target",
           "TCP connect time and failures to an in-scope target (no ICMP, no payload).",
           "Connect times, failure count and loss percentage.",
           ["network_path"], {"url": "in-scope http(s) URL", "samples": "1-20 (default 5)"},
           "TCP handshakes to the target port, closed immediately."),
    OpSpec("net.stats", "Interface statistics",
           "Per-interface byte/packet/error/drop counters since boot. No per-connection data.",
           "Counters per interface.", ["local_device"]),
    OpSpec("capture.packets", "Packet capture (opt-in)",
           "A short packet capture on the device, limited to traffic to/from the in-scope hosts "
           "named here (resolved on the device), using Wireshark's dumpcap. Off unless the "
           "device owner enables it; the agent shows it while it runs. The file is re-checked "
           "against the scope and stored as encrypted evidence, then analysed like any capture.",
           "Packets to/from the named in-scope hosts (optionally STUN/TURN messages) for at most "
           "120 s / 20 MB.", ["local_device", "network_path"],
           {"hosts": "in-scope host names (1-16)", "duration_s": "1-120 (default 30)",
            "max_kb": "64-20000 (default 5000)", "include_stun": "also STUN/TURN messages",
            "interface": "optional; default: the interface of the default route",
            "ports": "set by the controller from the authorizations (hosts limited to ports)"},
           "None generated; the device's own traffic is recorded."),
]}
MAX_CAPTURE_KB = 20_000


def validate_params(op: str, params: dict[str, Any], guard: ScopeGuard) -> dict[str, Any]:
    """Return sanitized params, or raise. Network targets must be inside the project's scope."""
    if op not in OPS:
        raise ValidationFailed(f"unknown operation {op!r}", hint=f"one of {', '.join(OPS)}")
    if op == "net.dns":
        hosts = params.get("hosts") or []
        if not isinstance(hosts, list) or len(hosts) > 10:
            raise ValidationFailed("hosts must be a list of at most 10 host names")
        clean = []
        for h in hosts:
            h = str(h).strip().lower().rstrip(".")
            if not guard.covers_host(h):
                raise ScopeViolation(f"{h} is not covered by an active authorization",
                                     hint="DNS lookups from agents are limited to in-scope hosts")
            clean.append(h)
        return {"hosts": clean}
    if op == "net.latency":
        url = str(params.get("url") or "")
        guard.require(url, Intrusiveness.safe)
        samples = params.get("samples", 5)
        if not isinstance(samples, int) or not 1 <= samples <= 20:
            raise ValidationFailed("samples must be an integer from 1 to 20")
        return {"url": url, "samples": samples}
    if op == "capture.packets":
        hosts = params.get("hosts") or []
        if not isinstance(hosts, list) or not 1 <= len(hosts) <= 16:
            raise ValidationFailed("hosts must list 1-16 in-scope host names")
        clean = []
        for h in hosts:
            h = str(h).strip().lower().rstrip(".")
            if not guard.covers_host(h):
                raise ScopeViolation(f"{h} is not covered by an active authorization",
                                     hint="device captures are limited to in-scope hosts")
            clean.append(h)
        duration, max_kb = params.get("duration_s", 30), params.get("max_kb", 5000)
        snaplen, iface = params.get("snaplen", 0), params.get("interface")
        if not isinstance(duration, int) or not 1 <= duration <= 120:
            raise ValidationFailed("duration_s must be an integer from 1 to 120")
        if not isinstance(max_kb, int) or not 64 <= max_kb <= MAX_CAPTURE_KB:
            raise ValidationFailed(f"max_kb must be an integer from 64 to {MAX_CAPTURE_KB}")
        if not isinstance(snaplen, int) or not (snaplen == 0 or 64 <= snaplen <= 65535):
            raise ValidationFailed("snaplen must be 0 or 64-65535")
        if iface is not None and (not isinstance(iface, str) or not 0 < len(iface) <= 255):
            raise ValidationFailed("interface must be a name")
        # Ports come from the authorizations, never from the request: a host authorized only
        # for some ports is captured only on those ports.
        ports = {h: list(p) for h in clean if (p := guard.host_ports(h))}
        return {"hosts": clean, "duration_s": duration, "max_kb": max_kb, "snaplen": snaplen,
                "interface": iface, "include_stun": bool(params.get("include_stun", False)),
                "ports": ports}
    if params:
        raise ValidationFailed(f"{op} takes no parameters")
    return {}


def catalogue() -> list[dict[str, Any]]:
    return [o.__dict__ for o in OPS.values()]
