"""Turn agent results into observations, interface snapshots and the device diagnostics view.

Device-local facts (interfaces, private addresses, gateway, resolvers, counters) are kept apart
from facts other parties can observe (the public address, NAT mappings). Each observation says
who can see it.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from strangerx.analyzers.base import Obs
from strangerx.analyzers.webrtc.candidates import classify_address, ipv6_is_eui64
from strangerx.core.ids import new_id, utcnow
from strangerx.db.models import AgentJob, Endpoint, NetworkInterface

OBSERVABLE = ["application_server", "remote_peer", "stun_turn"]
KNOWN_PUBLIC_RESOLVERS = {
    "8.8.8.8": "Google Public DNS", "8.8.4.4": "Google Public DNS", "1.1.1.1": "Cloudflare",
    "1.0.0.1": "Cloudflare", "9.9.9.9": "Quad9", "149.112.112.112": "Quad9",
    "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS",
    "2001:4860:4860::8888": "Google Public DNS", "2606:4700:4700::1111": "Cloudflare",
}


def _o(key: str, status: str, asset: str, detail: str, data: dict[str, Any], vis: list[str],
       evidence_id: str | None, endpoint_id: str, category: str = "endpoint") -> Obs:
    return Obs("agent", category, key, status, asset, detail, data, vis,
               [evidence_id] if evidence_id else [], endpoint_id)


def analyze(session: Session, job: AgentJob, data: dict[str, Any], evidence_id: str | None,
            label: str) -> list[Obs]:
    ep = job.endpoint_id
    asset = f"device:{label}"
    out: list[Obs] = []
    op = job.op
    if op == "system.info":
        e = session.get(Endpoint, ep)
        osv = " ".join(str(x) for x in (data.get("os"), data.get("os_version")) if x)
        if e is not None and osv and not e.os:
            e.os = osv[:200]
        out.append(_o("endpoint.system", "info", asset, f"{osv or 'unknown OS'} "
                      f"({data.get('arch', '?')}), agent {data.get('agent_version', '?')}.",
                      data, ["local_device"], evidence_id, ep))
    elif op == "net.interfaces":
        now = utcnow()
        for iface in data.get("interfaces", []):
            addrs = []
            for a in iface.get("addresses", []):
                addr = str(a.get("address", "")).split("%")[0]
                cls = classify_address(addr)
                addrs.append({**a, "address": addr, "class": cls})
                if a.get("family") == "ipv6" and cls == "public" and ipv6_is_eui64(addr):
                    out.append(_o(
                        "endpoint.ipv6_eui64", "exposure", f"{asset}:{iface.get('name')}",
                        f"Interface {iface.get('name')} has a global IPv6 address derived from its "
                        f"MAC address ({addr}). If the OS uses it for outgoing connections, every "
                        "server and WebRTC peer that sees it learns a stable hardware identifier.",
                        {"interface": iface.get("name"), "address": addr}, OBSERVABLE,
                        evidence_id, ep, "privacy"))
                if a.get("family") == "ipv4" and cls == "public":
                    out.append(_o(
                        "endpoint.public_address_on_interface", "info",
                        f"{asset}:{iface.get('name')}",
                        f"Interface {iface.get('name')} has a public IPv4 address ({addr}) with no "
                        "NAT in front. WebRTC host candidates from this device reveal it directly.",
                        {"interface": iface.get("name"), "address": addr}, OBSERVABLE,
                        evidence_id, ep, "privacy"))
            session.add(NetworkInterface(
                id=new_id("nif"), endpoint_id=ep, name=str(iface.get("name", "?"))[:100],
                addresses=addrs, mac_redacted=(iface.get("mac_oui") or None),
                is_up=bool(iface.get("is_up")), observed_at=now))
    elif op == "net.routes":
        gws = data.get("default_routes", [])
        out.append(_o("endpoint.default_route", "info", asset,
                      "Default route(s): " + (", ".join(
                          f"{g.get('family')} via {g.get('gateway')} ({g.get('interface')})"
                          for g in gws) or "none found") + ".",
                      data, ["local_device"], evidence_id, ep))
    elif op == "net.dns":
        res = data.get("resolvers", [])
        names = [f"{r.get('address')}" + (f" ({KNOWN_PUBLIC_RESOLVERS[r.get('address')]})"
                                          if r.get("address") in KNOWN_PUBLIC_RESOLVERS else "")
                 for r in res]
        out.append(_o("endpoint.dns", "info", asset,
                      f"Resolvers: {', '.join(names) or 'none found'}. The resolver operator sees "
                      "every host name this device looks up, including the target's.",
                      data, ["local_device", "network_path"], evidence_id, ep))
    elif op == "net.public_ip":
        obs = [o for o in data.get("observations", []) if o.get("ip")]
        ips = sorted({o["ip"] for o in obs})
        out.append(_o("endpoint.public_ip", "info", asset,
                      f"Address seen by others: {', '.join(ips) or 'unknown'} "
                      f"(sources: {', '.join(o.get('source', '?') for o in obs) or 'none'}). "
                      "Any server this device connects to, and WebRTC peers via server-reflexive "
                      "candidates, see this address. ISP/ASN values are registry estimates, not a "
                      "location.", data, OBSERVABLE, evidence_id, ep))
    elif op == "net.nat":
        v = data.get("verdict", {})
        out.append(_o("endpoint.nat", "info", asset,
                      f"NAT: {v.get('nat', 'unknown')}; mapping: {v.get('mapping', 'unknown')}"
                      f"{'; carrier-grade NAT (100.64.0.0/10) detected' if v.get('cgnat') else ''}."
                      + (" Destination-dependent mapping means direct peer-to-peer media will "
                         "often need a TURN relay." if v.get("mapping") == "endpoint_dependent"
                         else ""),
                      data, ["local_device", "stun_turn", "remote_peer"], evidence_id, ep))
    elif op == "net.latency":
        out.append(_o("endpoint.latency", "info", f"{asset}→{data.get('target')}",
                      f"TCP connect to {data.get('target')}: avg {data.get('avg_ms')} ms "
                      f"(min {data.get('min_ms')}, max {data.get('max_ms')}), "
                      f"{data.get('failed', 0)}/{len(data.get('samples', []))} failed "
                      f"({data.get('loss_pct', 0)}% loss).", data, ["network_path"],
                      evidence_id, ep))
    elif op == "net.stats":
        bad = [i for i in data.get("interfaces", [])
               if (i.get("errin", 0) + i.get("errout", 0) + i.get("dropin", 0) + i.get("dropout", 0))]
        out.append(_o("endpoint.interface_stats", "info", asset,
                      f"{len(data.get('interfaces', []))} interface(s); "
                      f"{len(bad)} with errors or drops since boot.", data, ["local_device"],
                      evidence_id, ep))
    return out


def _latest(session: Session, endpoint_id: str) -> dict[str, AgentJob]:
    latest: dict[str, AgentJob] = {}
    for j in session.scalars(select(AgentJob).where(
            AgentJob.endpoint_id == endpoint_id, AgentJob.status == "done")
            .order_by(AgentJob.finished_at.desc())):
        latest.setdefault(j.op, j)
    return latest


def diagnostics_view(session: Session, endpoint_id: str) -> dict[str, Any]:
    """Latest result per operation, split into device-local and observable-by-others."""
    latest = _latest(session, endpoint_id)

    def res(op: str) -> dict[str, Any]:
        j = latest.get(op)
        return (j.result or {}) if j else {}

    def when(op: str) -> str | None:
        j = latest.get(op)
        return j.finished_at.isoformat() if j and j.finished_at else None

    ifaces = res("net.interfaces").get("interfaces", [])
    local_addrs = [{"interface": i.get("name"), **a, "class": classify_address(
        str(a.get("address", "")).split("%")[0])} for i in ifaces for a in i.get("addresses", [])]
    public = [o for o in res("net.public_ip").get("observations", []) if o.get("ip")]
    stun = [s for s in res("net.nat").get("stun", []) if s.get("mapped_address")]
    return {
        "endpoint_id": endpoint_id,
        "device_local": {
            "system": {"data": res("system.info"), "observed_at": when("system.info")},
            "addresses": {"data": local_addrs, "observed_at": when("net.interfaces")},
            "interfaces": {"data": ifaces, "observed_at": when("net.interfaces")},
            "default_routes": {"data": res("net.routes").get("default_routes", []),
                               "observed_at": when("net.routes")},
            "dns_resolvers": {"data": res("net.dns").get("resolvers", []),
                              "observed_at": when("net.dns")},
            "interface_stats": {"data": res("net.stats").get("interfaces", []),
                                "observed_at": when("net.stats")},
            "note": "Seen only on this device — unless the OS or an app reveals it. Private "
                    "addresses reach WebRTC peers only through host candidates; check the WebRTC "
                    "analyzer for whether they were signaled.",
        },
        "observable_by_others": {
            "public_addresses": {"data": public, "observed_at": when("net.public_ip"),
                                 "visible_to": OBSERVABLE},
            "nat_mappings": {"data": stun, "verdict": res("net.nat").get("verdict"),
                             "observed_at": when("net.nat"),
                             "visible_to": ["stun_turn", "remote_peer"]},
            "dns_lookups": {"data": res("net.dns").get("lookups", []),
                            "observed_at": when("net.dns"), "visible_to": ["network_path"]},
            "latency": {"data": res("net.latency"), "observed_at": when("net.latency"),
                        "visible_to": ["network_path"]},
            "note": "ISP/ASN values are registry estimates. An IP address is never treated as a "
                    "physical address or GPS location.",
        },
    }
