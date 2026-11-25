from __future__ import annotations

import socket
from typing import Any

import psutil

from six_agent.ops.netutil import mac_oui


def interfaces(_params: dict[str, Any], _ctx: dict[str, Any]) -> dict[str, Any]:
    stats = psutil.net_if_stats()
    out = []
    for name, addrs in sorted(psutil.net_if_addrs().items()):
        entry: dict[str, Any] = {"name": name, "is_up": bool(stats[name].isup) if name in stats else None,
                                 "mtu": stats[name].mtu if name in stats else None,
                                 "mac_oui": None, "addresses": []}
        for a in addrs:
            if a.family == socket.AF_INET:
                entry["addresses"].append({"family": "ipv4", "address": a.address, "netmask": a.netmask})
            elif a.family == socket.AF_INET6:
                entry["addresses"].append({"family": "ipv6", "address": a.address.split("%")[0],
                                           "netmask": a.netmask})
            elif a.family == psutil.AF_LINK:
                entry["mac_oui"] = mac_oui(a.address)
        out.append(entry)
    return {"interfaces": out}


def local_addresses() -> list[str]:
    return [a["address"] for i in interfaces({}, {})["interfaces"] for a in i["addresses"]]


def stats(_params: dict[str, Any], _ctx: dict[str, Any]) -> dict[str, Any]:
    out = []
    for name, c in sorted(psutil.net_io_counters(pernic=True).items()):
        out.append({"name": name, "bytes_sent": c.bytes_sent, "bytes_recv": c.bytes_recv,
                    "packets_sent": c.packets_sent, "packets_recv": c.packets_recv,
                    "errin": c.errin, "errout": c.errout, "dropin": c.dropin, "dropout": c.dropout})
    return {"interfaces": out}
