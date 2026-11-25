"""Public address from IP-echo services the device owner approved (none by default).

Only an address, an ASN/organisation estimate and a country are kept; city, coordinates and
postal codes are discarded — an IP address is not a location.
"""

from __future__ import annotations

import json
import re
import ssl
import urllib.request
from typing import Any

KEEP = ("ip", "asn", "org", "country")


def parse_echo(body: bytes) -> dict[str, Any]:
    text = body.decode("utf-8", "replace").strip()
    try:
        d = json.loads(text)
    except ValueError:
        return {"ip": text[:64]} if re.fullmatch(r"[0-9a-fA-F:.]{2,64}", text) else {}
    if not isinstance(d, dict):
        return {}
    ip = d.get("ip") or d.get("query") or d.get("address")
    org = d.get("org") or d.get("isp") or d.get("as")
    asn = d.get("asn")
    if not asn and isinstance(org, str) and (m := re.match(r"(AS\d+)\s*(.*)", org)):
        asn, org = m.group(1), m.group(2) or org
    if isinstance(asn, dict):
        asn = asn.get("asn")
    country = d.get("country") or d.get("country_code") or d.get("countryCode")
    out = {"ip": ip, "asn": asn, "org": org, "country": country}
    return {k: (str(v)[:120] if v is not None else None) for k, v in out.items() if k in KEEP}


def fetch(url: str, timeout: float = 5.0) -> dict[str, Any]:
    if not url.startswith("https://"):
        return {"source": url, "error": "only https:// echo services are allowed"}
    req = urllib.request.Request(url, headers={"User-Agent": "six-agent/0.1", "Accept": "application/json"})  # noqa: S310 - https only
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:  # noqa: S310 - https only, checked above
            return {"source": url, **parse_echo(r.read(4096))}
    except Exception as e:  # report, never crash the agent
        return {"source": url, "error": f"{type(e).__name__}: {e}"[:300]}


def public_ip(_params: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
    approved: list[str] = ctx.get("approved_ip_echo", [])
    obs = [fetch(u) for u in approved]
    return {"observations": obs,
            "note": None if approved else "no third-party echo service approved on this device; "
                                           "the controller adds the address it observed"}
