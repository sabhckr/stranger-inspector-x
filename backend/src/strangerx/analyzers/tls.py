"""TLS handshake/certificate metadata analysis."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from strangerx.analyzers.base import Obs

EXPIRY_WARN_DAYS = 21


def analyze_tls(host: str, port: int, info: dict[str, Any], evidence_id: str | None,
                now: datetime | None = None) -> list[Obs]:
    asset = f"tls://{host}:{port}"
    ev = [evidence_id] if evidence_id else []
    vis = ["network_path", "application_server"]
    now = now or datetime.now(UTC)
    if info.get("error"):
        key = "tls.certificate_invalid" if info.get("verify_failed") else "tls.handshake_failed"
        return [Obs("tls", "tls", key, "fail", asset,
                    f"TLS handshake with {host}:{port} failed: {info['error']}", info, vis, ev)]
    out: list[Obs] = []
    version = info.get("version")
    if version in ("TLSv1", "TLSv1.1", "SSLv3"):
        out.append(Obs("tls", "tls", "tls.protocol_version", "fail", asset,
                       f"Negotiated obsolete protocol {version}.", info, vis, ev))
    else:
        out.append(Obs("tls", "tls", "tls.protocol_version", "pass", asset,
                       f"Negotiated {version} with {info.get('cipher')}.", info, vis, ev))
    not_after = info.get("not_after")
    if not_after:
        expires = datetime.fromisoformat(not_after)
        days = (expires - now).days
        status = "fail" if days < 0 else "weak" if days < EXPIRY_WARN_DAYS else "pass"
        out.append(Obs("tls", "tls", "tls.certificate_expiry", status, asset,
                       f"Certificate expires {expires.date()} ({days} days).",
                       {"not_after": not_after, "days_left": days}, vis, ev))
    out.append(Obs("tls", "network", "tls.sni_visible", "info", asset,
                   f"The server name '{host}' is sent in cleartext SNI and visible to on-path "
                   "observers (unless Encrypted Client Hello is used).",
                   {"alpn": info.get("alpn")}, ["network_path"], ev))
    return out
