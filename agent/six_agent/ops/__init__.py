"""The complete set of operations this agent can perform.

Mirrors strangerx/agents/ops.py on the controller. Anything else is refused, and the device
owner can disable any of these (``six-agent config --disable OP``).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from six_agent.ops import capture, dns, interfaces, latency, nat, public_ip, routes, system
from six_agent.ops.netutil import OpError

Impl = Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]]


@dataclass(frozen=True)
class Op:
    name: str
    impl: Impl
    summary: str
    traffic: str = "none"


OPS: dict[str, Op] = {o.name: o for o in [
    Op("system.info", system.system_info, "OS name/version, architecture, hostname, agent version."),
    Op("net.interfaces", interfaces.interfaces,
       "Interface names, IPv4/IPv6 addresses, up/down, MTU; MAC reduced to vendor prefix."),
    Op("net.routes", routes.routes, "Default gateway and interface per address family."),
    Op("net.dns", dns.dns, "Configured resolvers; lookups of in-scope hosts the controller names.",
       "DNS queries for the named in-scope hosts"),
    Op("net.public_ip", public_ip.public_ip,
       "Public IP from echo services YOU approved (none by default); ASN/org/country estimates.",
       "one HTTPS request per approved echo service"),
    Op("net.nat", nat.nat, "Address classes and NAT mapping via STUN servers YOU approved (none by default).",
       "STUN binding requests to approved servers"),
    Op("net.latency", latency.latency, "TCP connect time and loss to an in-scope target URL.",
       "TCP handshakes to the target, closed immediately"),
    Op("net.stats", interfaces.stats, "Per-interface byte/packet/error/drop counters."),
    Op("capture.packets", capture.capture,
       "OPT-IN. Packet capture (≤120 s, ≤20 MB) of traffic to/from in-scope hosts only, using "
       "Wireshark's dumpcap; shown on this terminal while it runs; the file is sent to the "
       "controller."),
]}
# Never enabled unless the device owner names them (enroll --only / config --enable).
OPT_IN = {"capture.packets"}

CAPTURE_KEYS = {"hosts", "duration_s", "max_kb", "snaplen", "interface", "include_stun", "ports"}
_HOST = re.compile(r"^[a-z0-9_.-]{1,253}$")


def validate(op: str, params: dict[str, Any]) -> dict[str, Any]:
    """Local re-validation: the agent does not trust the controller blindly."""
    if not isinstance(params, dict):
        raise OpError("bad_params", "params must be an object")
    if op == "net.dns":
        hosts = params.get("hosts", [])
        if not isinstance(hosts, list) or len(hosts) > 10 or \
                not all(isinstance(h, str) and _HOST.match(h) for h in hosts):
            raise OpError("bad_params", "hosts must be at most 10 host names")
        return {"hosts": hosts}
    if op == "net.latency":
        url, samples = params.get("url"), params.get("samples", 5)
        if not isinstance(url, str) or urlsplit(url).scheme not in ("http", "https"):
            raise OpError("bad_params", "url must be http(s)")
        if not isinstance(samples, int) or not 1 <= samples <= 20:
            raise OpError("bad_params", "samples must be 1-20")
        return {"url": url, "samples": samples}
    if op == "capture.packets":
        unknown = set(params) - CAPTURE_KEYS
        if unknown:  # e.g. a filter expression: the agent builds its own filter
            raise OpError("bad_params", f"unexpected parameter(s): {', '.join(sorted(unknown))}")
        hosts = params.get("hosts", [])
        if isinstance(hosts, list):
            hosts = [h.strip().lower().rstrip(".") if isinstance(h, str) else h for h in hosts]
        if not isinstance(hosts, list) or not 1 <= len(hosts) <= capture.MAX_HOSTS or \
                not all(isinstance(h, str) and _HOST.match(h) for h in hosts):
            raise OpError("bad_params", f"hosts must be 1-{capture.MAX_HOSTS} host names")
        duration, max_kb = params.get("duration_s", 30), params.get("max_kb", 5000)
        snaplen, iface = params.get("snaplen", 0), params.get("interface")
        if not isinstance(duration, int) or not 1 <= duration <= capture.MAX_DURATION_S:
            raise OpError("bad_params", f"duration_s must be 1-{capture.MAX_DURATION_S}")
        if not isinstance(max_kb, int) or not 64 <= max_kb <= capture.MAX_KB:
            raise OpError("bad_params", f"max_kb must be 64-{capture.MAX_KB}")
        if not isinstance(snaplen, int) or not (snaplen == 0 or 64 <= snaplen <= 65535):
            raise OpError("bad_params", "snaplen must be 0 or 64-65535")
        if iface is not None and (not isinstance(iface, str) or len(iface) > 255):
            raise OpError("bad_params", "interface must be a name")
        ports = params.get("ports") or {}
        if not isinstance(ports, dict) or any(
                h not in hosts or not isinstance(v, list) or not v or len(v) > 32
                or not all(isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536
                           for p in v) for h, v in ports.items()):
            raise OpError("bad_params", "ports must map named hosts to lists of 1-32 port numbers")
        return {"hosts": hosts, "duration_s": duration, "max_kb": max_kb, "snaplen": snaplen,
                "interface": iface, "include_stun": bool(params.get("include_stun", False)),
                "ports": {h: sorted(set(v)) for h, v in ports.items()}}
    if params:
        raise OpError("bad_params", f"{op} takes no parameters")
    return {}


def run(op: str, params: dict[str, Any], capabilities: list[str], ctx: dict[str, Any]) -> dict[str, Any]:
    if op not in OPS:
        raise OpError("unsupported_operation", f"this agent does not implement {op!r}")
    if op not in capabilities:
        raise OpError("capability_disabled", f"{op} is disabled by the device owner")
    return OPS[op].impl(validate(op, params), ctx)
