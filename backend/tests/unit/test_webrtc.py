import json
from pathlib import Path

import pytest

from strangerx.analyzers.webrtc.analysis import analyze_getstats, analyze_sdp, mask_ip
from strangerx.analyzers.webrtc.candidates import (
    classify_address,
    ipv6_is_eui64,
    parse_candidate_line,
)
from strangerx.analyzers.webrtc.sdp import parse_sdp, redact_sdp
from strangerx.analyzers.webrtc.stats import StatsFormatError, load_getstats

FX = Path(__file__).parent.parent / "fixtures" / "webrtc"


@pytest.mark.parametrize("addr,cls", [
    ("192.168.1.2", "private"), ("10.1.2.3", "private"), ("100.64.1.1", "cgnat"),
    ("8.8.8.8", "public"), ("198.51.100.4", "public"), ("127.0.0.1", "loopback"),
    ("169.254.1.1", "link_local"), ("fe80::1", "link_local"), ("fd00::1", "ula"),
    ("abc.local", "mdns"), ("0.0.0.0", "unspecified"), ("garbage", "unknown"), (None, "unknown"),
])
def test_classify(addr, cls):
    assert classify_address(addr) == cls


def test_eui64():
    assert ipv6_is_eui64("2001:db8::211:22ff:fe33:4455")
    assert not ipv6_is_eui64("2001:db8::1234:5678:9abc:def0")
    assert not ipv6_is_eui64("192.168.1.1")


def test_candidate_line():
    c = parse_candidate_line("a=candidate:2 1 udp 1686052607 198.51.100.17 61000 typ srflx "
                             "raddr 192.168.1.23 rport 54321 generation 0", "local")
    assert c and c.candidate_type == "srflx" and c.port == 61000
    assert c.related_address == "192.168.1.23" and c.related_port == 54321
    assert parse_candidate_line("candidate:garbage", "local") is None


def test_mask_ip():
    assert mask_ip("203.0.113.45") == "203.0.113.x"
    assert mask_ip("2001:db8:85a3::1").startswith("2001:db8:85a3")


def keyed(obs):
    return {(o.key, o.status) for o in obs}


def test_direct_path_exposes_peer_address():
    [pc] = load_getstats((FX / "getstats_direct_chrome.json").read_bytes())
    an = analyze_getstats(pc, "dev_A", "ev_1")
    assert an.selected and an.selected.stats_id == "CPa1b2_c3d4"
    assert an.selected.selection_basis == "transport"
    k = keyed(an.observations)
    assert ("webrtc.peer_address_in_selected_path", "exposure") in k
    assert ("webrtc.remote_candidates_exposed", "exposure") in k
    assert ("webrtc.local_host_address_unobfuscated", "exposure") in k
    assert ("webrtc.ipv6_eui64", "exposure") in k
    assert ("webrtc.dtls", "pass") in k
    assert all(o.observed_by == "dev_A" and o.evidence_ids == ["ev_1"] for o in an.observations)
    s = an.summary()
    assert s["selected_pair"]["path"] == "direct"
    assert s["selected_pair"]["current_rtt_ms"] == 42.0
    # Human-facing text never contains the full remote address
    peer = next(o for o in an.observations if o.key == "webrtc.peer_address_in_selected_path")
    assert "203.0.113.45" not in peer.detail and "203.0.113.x" in peer.detail
    # The relay remote candidate is not counted as exposure
    rc = next(o for o in an.observations if o.key == "webrtc.remote_candidates_exposed")
    assert {c["candidate_type"] for c in rc.data["candidates"]} == {"srflx", "host"}


def test_relay_path_is_not_exposure():
    [pc] = load_getstats((FX / "getstats_relay_map.json").read_bytes())
    an = analyze_getstats(pc, None, "ev")
    k = keyed(an.observations)
    assert ("webrtc.relay_path", "pass") in k
    assert ("webrtc.remote_candidates_exposed", "pass") in k
    assert ("webrtc.local_host_address_unobfuscated", "pass") in k
    assert not any(s == "exposure" for _, s in k)


def test_webrtc_internals_dump_reconstructs_last_values():
    [pc] = load_getstats((FX / "webrtc_internals_dump.json").read_bytes())
    assert pc.reports["CP9"]["state"] == "succeeded"
    assert pc.reports["CP9"]["nominated"] is True
    assert pc.reports["T01"]["dtlsState"] == "connected"
    assert pc.warnings  # the garbage series is reported, not silently dropped
    an = analyze_getstats(pc, None, "ev")
    assert an.selected and an.selected.stats_id == "CP9"
    assert ("webrtc.stats_partial", "info") in keyed(an.observations)
    assert ("webrtc.peer_address_in_selected_path", "exposure") in keyed(an.observations)


def test_selected_pair_never_assumed_without_basis():
    stats = [
        {"id": "L", "type": "local-candidate", "candidateType": "host", "address": "10.0.0.1"},
        {"id": "R", "type": "remote-candidate", "candidateType": "srflx", "address": "198.51.100.1"},
        {"id": "P1", "type": "candidate-pair", "localCandidateId": "L", "remoteCandidateId": "R",
         "state": "in-progress"},
    ]
    [pc] = load_getstats(json.dumps(stats))
    an = analyze_getstats(pc, None, "ev")
    assert an.selected is None
    assert not any(o.key == "webrtc.peer_address_in_selected_path" for o in an.observations)
    # but the received remote candidate is still an exposure in its own right
    assert ("webrtc.remote_candidates_exposed", "exposure") in keyed(an.observations)


def test_firefox_selected_flag():
    stats = [{"id": "P", "type": "candidate-pair", "selected": True, "state": "succeeded",
              "localCandidateId": "L", "remoteCandidateId": "R"}]
    [pc] = load_getstats(json.dumps(stats))
    an = analyze_getstats(pc, None, "ev")
    assert an.selected and an.selected.selection_basis == "firefox_selected"


@pytest.mark.parametrize("raw", [b"not json", b"[]", b'{"a": 1}', b'{"PeerConnections": {}}'])
def test_bad_stats_rejected_with_reason(raw):
    with pytest.raises(StatsFormatError):
        load_getstats(raw)


def test_empty_export_reported():
    [pc] = load_getstats(json.dumps([{"id": "x", "type": "codec"}]))
    assert ("webrtc.stats_empty", "info") in keyed(analyze_getstats(pc, None, "ev").observations)


def test_sdp_parse_and_redact():
    text = (FX / "offer_local.sdp").read_text()
    sdp = parse_sdp(text, "local")
    assert [m.kind for m in sdp.media] == ["audio", "video"]
    assert sdp.bundle == ["0", "1"]
    assert sdp.fingerprints == ["sha-256"]
    assert len(sdp.candidates) == 3
    assert sdp.redacted_lines == 2
    red = redact_sdp(text)
    assert "supersecretpasswordvalue" not in red and "a=ice-pwd:[REDACTED:len=" in red
    k = keyed(analyze_sdp(sdp, "sdp:test", "dev_A", "ev"))
    assert ("sdp.candidates_exposed", "exposure") in k
    assert ("sdp.unencrypted_media", "fail") not in k


def test_sdp_unencrypted_and_sdes():
    sdp = parse_sdp("v=0\r\nm=audio 5004 RTP/AVP 0\r\nm=video 5006 RTP/SAVP 96\r\n"
                    "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:KEY\r\n", "remote")
    k = keyed(analyze_sdp(sdp, "sdp:x", None, "ev"))
    assert ("sdp.unencrypted_media", "fail") in k
    assert ("sdp.sdes_keys", "fail") in k
