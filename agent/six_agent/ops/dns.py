from __future__ import annotations

import platform
import re
import socket
import time
from pathlib import Path
from typing import Any

from six_agent.ops.netutil import OpError, classify, run_fixed


def parse_scutil(text: str) -> list[str]:
    """Default (unscoped, no search domain) resolvers from ``scutil --dns``."""
    out: list[str] = []
    main = text.split("DNS configuration (for scoped queries)")[0]
    for block in re.split(r"\nresolver #\d+\n", main)[1:]:
        if re.search(r"^\s*domain\s*:", block, re.M):
            continue
        for m in re.finditer(r"nameserver\[\d+\]\s*:\s*(\S+)", block):
            if m.group(1) not in out:
                out.append(m.group(1))
    return out


def parse_resolv_conf(text: str) -> list[str]:
    out: list[str] = []
    for line in text.splitlines():
        parts = line.split("#")[0].split()
        if len(parts) >= 2 and parts[0] == "nameserver" and parts[1] not in out:
            out.append(parts[1])
    return out


def resolvers() -> tuple[list[str], str]:
    sysname = platform.system()
    if sysname == "Darwin":
        return parse_scutil(run_fixed(("/usr/sbin/scutil", "--dns"))), "scutil --dns"
    if sysname == "Linux":
        p = Path("/etc/resolv.conf")
        return (parse_resolv_conf(p.read_text()) if p.exists() else []), "/etc/resolv.conf"
    raise OpError("unsupported_platform", f"resolver discovery is not implemented on {sysname}")


def dns(params: dict[str, Any], _ctx: dict[str, Any]) -> dict[str, Any]:
    addrs, method = resolvers()
    res = [{"address": a, "class": classify(a),
            "note": "local stub resolver (forwards elsewhere)" if classify(a) == "loopback" else None}
           for a in addrs]
    lookups = []
    for host in params.get("hosts", []):
        t0 = time.perf_counter()
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
            answers = sorted({str(i[4][0]) for i in infos})
            lookups.append({"host": host, "addresses": answers,
                            "ms": round((time.perf_counter() - t0) * 1000, 1), "error": None})
        except OSError as e:
            lookups.append({"host": host, "addresses": [],
                            "ms": round((time.perf_counter() - t0) * 1000, 1), "error": str(e)})
    return {"resolvers": res, "lookups": lookups, "method": method}
