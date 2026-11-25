"""WebRTC privacy and transport analysis over getStats() and SDP metadata.

Perspective matters. A getStats export is taken on *one* device (``observed_by``):

* ``local-candidate`` entries are this device's own candidates. They were gathered
  locally; whether they were signaled to the peer cannot be proven from this
  export alone (cross-device correlation proves it — phase 9).
* ``remote-candidate`` entries are the **other participant's** candidates that
  reached this device — i.e. what a stranger in the session can see.
* The selected candidate pair is the path media actually uses. A gathered
  candidate is never assumed to be the selected one.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from strangerx.analyzers.base import Obs
from strangerx.analyzers.webrtc.candidates import Candidate, visibility_for
from strangerx.analyzers.webrtc.sdp import ParsedSdp
from strangerx.analyzers.webrtc.stats import PeerConnectionStats

EXPOSING = {"public", "private", "cgnat", "ula", "link_local"}
A = "webrtc"


def mask_ip(addr: str | None) -> str:
    """Mask the host part for human-facing text; full value stays in encrypted evidence."""
    if not addr:
        return "?"
    if ":" in addr:
        groups = addr.split(":")
        return ":".join(groups[:3]) + ":…"
    parts = addr.split(".")
    return ".".join(parts[:3]) + ".x" if len(parts) == 4 else addr


@dataclass
class PairInfo:
    stats_id: str
    local_id: str | None
    remote_id: str | None
    state: str | None
    nominated: bool | None
    selected: bool
    selection_basis: str  # transport | firefox_selected | nominated_succeeded | none
    current_rtt: float | None
    bytes_sent: int | None
    bytes_received: int | None


@dataclass
class WebRTCAnalysis:
    label: str
    candidates: list[Candidate] = field(default_factory=list)
    pairs: list[PairInfo] = field(default_factory=list)
    selected: PairInfo | None = None
    transport: dict[str, Any] = field(default_factory=dict)
    quality: dict[str, Any] = field(default_factory=dict)
    observations: list[Obs] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        sel = self.selected
        by_id = {c.stats_id: c for c in self.candidates}
        lc = by_id.get(sel.local_id) if sel else None
        rc = by_id.get(sel.remote_id) if sel else None
        return {
            "label": self.label,
            "candidate_counts": _counts(self.candidates),
            "selected_pair": None if not sel else {
                "stats_id": sel.stats_id, "basis": sel.selection_basis, "state": sel.state,
                "local_type": lc.candidate_type if lc else None,
                "remote_type": rc.candidate_type if rc else None,
                "protocol": lc.protocol if lc else None,
                "path": _path_kind(lc, rc),
                "current_rtt_ms": None if sel.current_rtt is None else round(sel.current_rtt * 1000, 1),
            },
            "transport": self.transport,
            "quality": self.quality,
        }


def _counts(cands: list[Candidate]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {"local": {}, "remote": {}}
    for c in cands:
        out[c.side][c.candidate_type] = out[c.side].get(c.candidate_type, 0) + 1
    return out


def _path_kind(lc: Candidate | None, rc: Candidate | None) -> str:
    if not lc or not rc:
        return "unknown"
    if "relay" in (lc.candidate_type, rc.candidate_type):
        return "relayed"
    return "direct"


def _num(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _int(v: Any) -> int | None:
    f = _num(v)
    return int(f) if f is not None else None


def _bool(v: Any) -> bool | None:
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.lower() in ("true", "false"):
        return v.lower() == "true"
    return None


def extract(pc: PeerConnectionStats) -> WebRTCAnalysis:
    an = WebRTCAnalysis(label=pc.label)
    for t, side in (("local-candidate", "local"), ("remote-candidate", "remote")):
        for r in pc.of_type(t):
            an.candidates.append(Candidate(
                side=side,
                candidate_type=str(r.get("candidateType", "unknown")),
                protocol=(r.get("protocol") or None),
                address=r.get("address") or r.get("ip") or None,
                port=_int(r.get("port")),
                stats_id=str(r.get("id")),
                relay_protocol=r.get("relayProtocol"),
                network_type=r.get("networkType"),
                url=r.get("url"),
            ))
    transports = pc.of_type("transport")
    selected_id = None
    for tr in transports:
        selected_id = selected_id or tr.get("selectedCandidatePairId")
    if transports:
        tr = transports[0]
        an.transport = {k: tr.get(k) for k in (
            "dtlsState", "tlsVersion", "dtlsCipher", "srtpCipher", "iceState", "iceRole",
            "selectedCandidatePairChanges", "dtlsRole") if tr.get(k) is not None}
    pairs = pc.of_type("candidate-pair")
    succeeded_nominated = [p for p in pairs if _bool(p.get("nominated")) and
                           p.get("state") == "succeeded"]
    for p in pairs:
        pid = str(p.get("id"))
        basis = "none"
        selected = False
        if selected_id and pid == selected_id:
            selected, basis = True, "transport"
        elif not selected_id and _bool(p.get("selected")):
            selected, basis = True, "firefox_selected"
        elif not selected_id and len(succeeded_nominated) == 1 and p is succeeded_nominated[0]:
            selected, basis = True, "nominated_succeeded"
        info = PairInfo(pid, p.get("localCandidateId"), p.get("remoteCandidateId"),
                        p.get("state"), _bool(p.get("nominated")), selected, basis,
                        _num(p.get("currentRoundTripTime")), _int(p.get("bytesSent")),
                        _int(p.get("bytesReceived")))
        an.pairs.append(info)
        if selected:
            an.selected = info
    q: dict[str, Any] = {}
    for r in pc.of_type("inbound-rtp"):
        kind = r.get("kind") or r.get("mediaType") or "media"
        q[f"inbound_{kind}"] = {k: r.get(k) for k in (
            "jitter", "packetsLost", "packetsReceived", "bytesReceived", "framesDecoded",
            "framesDropped", "framesPerSecond", "frameWidth", "frameHeight") if r.get(k) is not None}
    for r in pc.of_type("outbound-rtp"):
        kind = r.get("kind") or r.get("mediaType") or "media"
        q[f"outbound_{kind}"] = {k: r.get(k) for k in (
            "bytesSent", "packetsSent", "framesEncoded", "framesPerSecond",
            "qualityLimitationReason") if r.get(k) is not None}
    for r in pc.of_type("remote-inbound-rtp"):
        kind = r.get("kind") or "media"
        q[f"remote_inbound_{kind}"] = {k: r.get(k) for k in (
            "roundTripTime", "fractionLost", "jitter", "packetsLost") if r.get(k) is not None}
    an.quality = q
    return an


def analyze_getstats(pc: PeerConnectionStats, observed_by: str | None,
                     evidence_id: str | None) -> WebRTCAnalysis:
    an = extract(pc)
    ev = [evidence_id] if evidence_id else []
    asset = f"webrtc:{pc.label}"
    obs = an.observations

    def add(key: str, status: str, detail: str, data: dict[str, Any], vis: list[str],
            category: str = "webrtc") -> None:
        obs.append(Obs(A, category, key, status, asset, detail, data, vis, ev,  # type: ignore[arg-type]
                       observed_by))

    if pc.warnings:
        add("webrtc.stats_partial", "info", f"{len(pc.warnings)} stats series could not be read.",
            {"warnings": pc.warnings[:50]}, ["local_device"])
    if not an.candidates and not an.pairs:
        add("webrtc.stats_empty", "info",
            "The export has no ICE candidates or candidate pairs; it may have been taken before "
            "ICE gathering or after the connection closed.", {}, ["local_device"])
        return an

    by_id = {c.stats_id: c for c in an.candidates}
    sel = an.selected
    lc = by_id.get(sel.local_id) if sel else None
    rc = by_id.get(sel.remote_id) if sel else None

    # --- selected path
    if sel is None:
        add("webrtc.selected_pair", "info",
            "No selected candidate pair could be determined; media path is unknown. Candidates "
            "below were gathered or received but may never have carried media.",
            {"pairs": len(an.pairs)}, ["local_device"])
    else:
        path = _path_kind(lc, rc)
        add("webrtc.selected_pair", "info",
            f"Media path is {path}: local {lc.candidate_type if lc else '?'} "
            f"({lc.protocol if lc else '?'}) ↔ remote {rc.candidate_type if rc else '?'} "
            f"[selection basis: {sel.selection_basis}].",
            {"path": path, "basis": sel.selection_basis, "state": sel.state,
             "local": lc.to_dict() if lc else None, "remote": rc.to_dict() if rc else None,
             "current_rtt": sel.current_rtt}, ["local_device"])
        if rc and rc.candidate_type != "relay" and rc.address_class in EXPOSING:
            add("webrtc.peer_address_in_selected_path", "exposure",
                f"Media flows directly to the remote participant's {rc.address_class} address "
                f"{mask_ip(rc.address)} ({rc.candidate_type}). That participant's address is "
                "visible to this device, and this device's address is visible to them.",
                {"remote": rc.to_dict(), "local": lc.to_dict() if lc else None,
                 "basis": sel.selection_basis},
                ["local_device", "remote_peer", "network_path"], category="privacy")
        if path == "relayed":
            add("webrtc.relay_path", "pass",
                "Media is relayed through TURN on the selected path, so the peer's transport "
                "address on that path is the relay's, not the participant's.",
                {"local": lc.to_dict() if lc else None, "remote": rc.to_dict() if rc else None},
                ["stun_turn"])

    # --- remote participant's candidates received by this device
    remote_exposed = [c for c in an.candidates
                      if c.side == "remote" and c.candidate_type != "relay"
                      and c.address_class in EXPOSING]
    if remote_exposed:
        classes = sorted({c.address_class for c in remote_exposed})
        add("webrtc.remote_candidates_exposed", "exposure",
            f"This device received {len(remote_exposed)} non-relay ICE candidate(s) of the remote "
            f"participant with {', '.join(classes)} addresses "
            f"({', '.join(mask_ip(c.address) for c in remote_exposed[:5])}). Any participant "
            "can read these from their own browser.",
            {"candidates": [c.to_dict() for c in remote_exposed], "classes": classes},
            ["local_device", "remote_peer", "application_server"], category="privacy")
    elif any(c.side == "remote" for c in an.candidates):
        add("webrtc.remote_candidates_exposed", "pass",
            "All remote candidates received are relay or obfuscated (mDNS) candidates.",
            {"counts": _counts(an.candidates)["remote"]}, ["local_device"], category="privacy")

    # --- this device's own candidates
    local_host = [c for c in an.candidates if c.side == "local" and c.candidate_type == "host"]
    raw_host = [c for c in local_host if c.address_class in EXPOSING]
    mdns = [c for c in local_host if c.address_class == "mdns"]
    if raw_host:
        add("webrtc.local_host_address_unobfuscated", "exposure",
            f"{len(raw_host)} local host candidate(s) carry raw "
            f"{', '.join(sorted({c.address_class for c in raw_host}))} addresses instead of "
            "mDNS names. If signaled (normal with trickle ICE) they reach the signaling server "
            "and the remote participant. Chromium exposes raw host addresses once the page has "
            "camera/microphone permission.",
            {"candidates": [c.to_dict() for c in raw_host], "mdns_count": len(mdns)},
            ["local_device", "application_server", "remote_peer"], category="privacy")
    elif mdns:
        add("webrtc.local_host_address_unobfuscated", "pass",
            f"{len(mdns)} local host candidate(s) are mDNS-obfuscated.",
            {"mdns_count": len(mdns)}, ["local_device"], category="privacy")
    srflx = [c for c in an.candidates if c.side == "local" and c.candidate_type == "srflx"]
    if srflx:
        add("webrtc.local_public_address_gathered", "info",
            f"STUN reported this device's public address(es) "
            f"{', '.join(mask_ip(c.address) for c in srflx[:3])}. The STUN server necessarily "
            "sees it; the peer sees it if the candidate is signaled or used.",
            {"candidates": [c.to_dict() for c in srflx]},
            visibility_for(srflx[0], signaled=False), category="privacy")
    eui = [c for c in an.candidates if c.eui64]
    if eui:
        add("webrtc.ipv6_eui64", "exposure",
            "An IPv6 candidate uses a MAC-derived (EUI-64) interface identifier, a stable "
            "hardware identifier that survives network changes.",
            {"candidates": [c.to_dict() for c in eui]},
            ["local_device", "remote_peer", "application_server"], category="privacy")

    # --- DTLS/SRTP
    tr = an.transport
    if tr:
        state = tr.get("dtlsState")
        status = "pass" if state == "connected" else "info"
        add("webrtc.dtls", status,
            f"DTLS state {state}, {tr.get('tlsVersion', '?')} / {tr.get('dtlsCipher', '?')}, "
            f"SRTP {tr.get('srtpCipher', '?')}.", dict(tr), ["local_device", "network_path"])
        if tr.get("iceState") == "failed":
            add("webrtc.ice_failed", "fail", "ICE transport state is 'failed'.", dict(tr),
                ["local_device"], category="network")

    # --- quality
    if an.quality:
        add("webrtc.quality", "info", "RTP quality statistics captured.", an.quality,
            ["local_device"], category="network")
    return an


def analyze_sdp(sdp: ParsedSdp, asset: str, observed_by: str | None,
                evidence_id: str | None) -> list[Obs]:
    ev = [evidence_id] if evidence_id else []
    out: list[Obs] = []
    signaled_vis = ["application_server", "remote_peer"]
    for m in sdp.media:
        proto = m.proto.upper()
        if m.port == 0:
            continue
        if "SAVP" not in proto and "DTLS" not in proto and m.kind in ("audio", "video"):
            out.append(Obs(A, "webrtc", "sdp.unencrypted_media", "fail", asset,
                           f"Media section '{m.kind}' uses unencrypted profile {m.proto}.",
                           {"media": m.__dict__}, ["network_path"], ev, observed_by))
        if m.has_sdes_crypto:
            out.append(Obs(A, "webrtc", "sdp.sdes_keys", "fail", asset,
                           f"Media section '{m.kind}' carries SDES a=crypto keys; the signaling "
                           "server can read the media keys.", {"media": m.kind},
                           ["application_server"], ev, observed_by))
    weak = [f for f in sdp.fingerprints if f in ("sha-1", "md5")]
    if weak:
        out.append(Obs(A, "webrtc", "sdp.weak_fingerprint", "weak", asset,
                       f"DTLS fingerprint uses {', '.join(weak)}.", {"algorithms": sdp.fingerprints},
                       signaled_vis, ev, observed_by))
    exposing = [c for c in sdp.candidates if c.candidate_type != "relay"
                and c.address_class in EXPOSING]
    if exposing:
        who = "this device's" if sdp.side == "local" else "the remote participant's"
        out.append(Obs(A, "privacy", "sdp.candidates_exposed", "exposure", asset,
                       f"The {sdp.side} SDP embeds {len(exposing)} of {who} non-relay candidates "
                       f"({', '.join(sorted({c.address_class for c in exposing}))}). Everything "
                       "in SDP is visible to the signaling server and the remote participant.",
                       {"candidates": [c.to_dict() for c in exposing]},
                       signaled_vis, ev, observed_by))
    addr_class = None
    for addr in [sdp.session_connection_address] + [m.connection_address for m in sdp.media]:
        if addr and addr not in ("0.0.0.0", "::") and addr_class is None:  # noqa: S104
            from strangerx.analyzers.webrtc.candidates import classify_address
            cls = classify_address(addr)
            if cls in EXPOSING:
                addr_class = cls
                out.append(Obs(A, "privacy", "sdp.connection_address", "exposure", asset,
                               f"SDP c= line carries a {cls} address {mask_ip(addr)}.",
                               {"address": addr, "class": cls}, signaled_vis, ev, observed_by))
    if sdp.redacted_lines:
        out.append(Obs(A, "webrtc", "sdp.credentials_redacted", "info", asset,
                       f"{sdp.redacted_lines} credential line(s) (ice-pwd/ufrag/crypto) were "
                       "redacted before storage.", {}, ["local_device"], ev, observed_by))
    return out
