from __future__ import annotations

import socket
from typing import Any

from six_agent.ops.interfaces import local_addresses
from six_agent.ops.netutil import classify
from six_agent.ops.stun import binding


def verdict(local: list[str], stun: list[dict[str, Any]], observed_ip: str | None) -> dict[str, Any]:
    ok = [s for s in stun if s.get("mapped_address")]
    notes = []
    public = ok[0]["mapped_address"] if ok else (observed_ip if classify(observed_ip) == "public" else None)
    if public is None:
        nat = "unknown"
        notes.append("no public address known (no approved STUN server answered and the "
                     "controller is reached over a private network)")
    else:
        nat = "none" if public in local else "present"
    if len(ok) >= 2:
        same = len({(s["mapped_address"], s["mapped_port"]) for s in ok}) == 1
        mapping = "endpoint_independent" if same else "endpoint_dependent"
    else:
        mapping = "unknown"
        notes.append("mapping behaviour needs two approved STUN servers")
    cgnat = any(classify(a) == "cgnat" for a in local) or \
        any(classify(s.get("mapped_address")) == "cgnat" for s in ok)
    return {"nat": nat, "mapping": mapping, "cgnat": cgnat, "notes": notes}


def nat(_params: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
    local = local_addresses()
    results = []
    servers: list[str] = ctx.get("approved_stun", [])
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", 0))  # noqa: S104 - ephemeral client port for STUN replies
        local_port = sock.getsockname()[1]
        for s in servers:
            host, _, port = s.rpartition(":")
            try:
                addr = socket.getaddrinfo(host, int(port), socket.AF_INET, socket.SOCK_DGRAM)[0][4]
                r = binding(sock, (addr[0], addr[1]))
            except (OSError, ValueError) as e:
                r = {"mapped_address": None, "mapped_port": None, "ms": None, "error": str(e)}
            results.append({"server": s, "local_port": local_port, **r})
    return {"local": [{"address": a, "class": classify(a)} for a in local],
            "stun": results, "verdict": verdict(local, results, ctx.get("observed_ip"))}
