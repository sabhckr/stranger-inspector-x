from __future__ import annotations

import ipaddress
import platform
import socket
import struct
from pathlib import Path
from typing import Any

from six_agent.ops.netutil import OpError, run_fixed


def parse_macos_route(text: str, family: str) -> dict[str, Any] | None:
    fields = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            fields[k.strip()] = v.strip()
    gw = fields.get("gateway")
    if not gw:
        return None
    return {"family": family, "gateway": gw.split("%")[0], "interface": fields.get("interface")}


def parse_proc_route(text: str) -> list[dict[str, Any]]:
    out = []
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) >= 8 and cols[1] == "00000000" and cols[7] == "00000000":
            gw = socket.inet_ntoa(struct.pack("<L", int(cols[2], 16)))
            if gw != "0.0.0.0":  # noqa: S104 - parsing, not binding
                out.append({"family": "ipv4", "gateway": gw, "interface": cols[0]})
    return out


def parse_proc_ipv6_route(text: str) -> list[dict[str, Any]]:
    out = []
    for line in text.splitlines():
        cols = line.split()
        if len(cols) >= 10 and cols[0] == "0" * 32 and cols[1] == "00" and cols[4] != "0" * 32:
            gw = str(ipaddress.IPv6Address(bytes.fromhex(cols[4])))
            out.append({"family": "ipv6", "gateway": gw, "interface": cols[9]})
    return out


def routes(_params: dict[str, Any], _ctx: dict[str, Any]) -> dict[str, Any]:
    sysname = platform.system()
    if sysname == "Darwin":
        found = [r for r in (
            parse_macos_route(run_fixed(("/sbin/route", "-n", "get", "default")), "ipv4"),
            parse_macos_route(run_fixed(("/sbin/route", "-n", "get", "-inet6", "default")), "ipv6"),
        ) if r]
        return {"default_routes": found, "method": "route -n get default"}
    if sysname == "Linux":
        found = []
        p4, p6 = Path("/proc/net/route"), Path("/proc/net/ipv6_route")
        if p4.exists():
            found += parse_proc_route(p4.read_text())
        if p6.exists():
            found += parse_proc_ipv6_route(p6.read_text())
        return {"default_routes": found, "method": "/proc/net/route"}
    raise OpError("unsupported_platform", f"default-route discovery is not implemented on {sysname}")
