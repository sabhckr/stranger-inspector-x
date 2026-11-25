"""RTCPeerConnection.getStats() import.

Accepted inputs:

* a JSON array of stats objects (``[...(await pc.getStats()).values()]``)
* a JSON object mapping stats id → stats object
* a ``chrome://webrtc-internals`` dump (``{"PeerConnections": {...}}``); for each
  stats id the **last** sampled value of every attribute is reconstructed
* ``{"peerConnections": [{"label": ..., "stats": <array|object>}]}`` (SIX extension export)
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any


@dataclass
class PeerConnectionStats:
    label: str
    reports: dict[str, dict[str, Any]]
    warnings: list[str] = field(default_factory=list)

    def of_type(self, t: str) -> list[dict[str, Any]]:
        return [r for r in self.reports.values() if r.get("type") == t]


class StatsFormatError(ValueError):
    pass


def _from_reports(obj: Any) -> dict[str, dict[str, Any]]:
    if isinstance(obj, list):
        out = {}
        for i, r in enumerate(obj):
            if isinstance(r, dict) and "type" in r:
                out[str(r.get("id", f"#{i}"))] = r
        return out
    if isinstance(obj, dict):
        return {str(k): v for k, v in obj.items() if isinstance(v, dict) and "type" in v}
    raise StatsFormatError("stats must be an array or an object of stats reports")


def _from_internals(pc_id: str, pc: dict[str, Any]) -> PeerConnectionStats:
    stats = pc.get("stats", {})
    reports: dict[str, dict[str, Any]] = {}
    warnings: list[str] = []
    for key, series in stats.items():
        if not isinstance(series, dict) or "-" not in key:
            continue
        sid, _, attr = key.rpartition("-")
        rtype = series.get("statsType")
        try:
            values = json.loads(series.get("values", "[]"))
        except (TypeError, json.JSONDecodeError):
            warnings.append(f"unparseable values for {key}")
            continue
        if not values:
            continue
        rep = reports.setdefault(sid, {"id": sid, "type": rtype})
        val = values[-1]
        if isinstance(val, str) and val.startswith('"') and val.endswith('"'):
            val = val[1:-1]
        rep[attr] = val
    label = pc.get("url") or pc_id
    return PeerConnectionStats(label=f"{label} ({pc_id})", reports=reports, warnings=warnings)


def load_getstats(raw: bytes | str) -> list[PeerConnectionStats]:
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise StatsFormatError(f"not valid JSON: {exc.msg} at line {exc.lineno}") from exc
    if isinstance(doc, dict) and isinstance(doc.get("PeerConnections"), dict):
        pcs = [_from_internals(k, v) for k, v in doc["PeerConnections"].items()
               if isinstance(v, dict)]
        if not pcs:
            raise StatsFormatError("webrtc-internals dump contains no peer connections")
        return pcs
    if isinstance(doc, dict) and isinstance(doc.get("peerConnections"), list):
        return [PeerConnectionStats(str(pc.get("label", f"pc{i}")), _from_reports(pc.get("stats")))
                for i, pc in enumerate(doc["peerConnections"])]
    reports = _from_reports(doc)
    if not reports:
        raise StatsFormatError("no stats reports with a 'type' field were found")
    return [PeerConnectionStats("pc0", reports)]
