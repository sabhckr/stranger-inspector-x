"""Packet capture: file validation, scope filters, TShark analysis, live capture, recovery.

The TShark/dumpcap tests run the real Wireshark tools. Their input is the synthetic,
protocol-correct scenario in ``tests/support/pcapgen.py`` (documentation address ranges); live
capture reads it from a named pipe because opening a real interface needs BPF permissions.
"""

from __future__ import annotations

import gzip
import json
import os
import shutil
import threading
import time
from pathlib import Path

import pytest
from sqlalchemy import select, text

from strangerx.capture import pcapfile
from strangerx.capture.scopefilter import build_bpf, parse_ip, target_host
from strangerx.capture.tools import Tools
from strangerx.db.models import Capture, Evidence, Finding
from tests.integration.conftest import authorize
from tests.support import pcapgen as g

HAVE_TSHARK = shutil.which("tshark") is not None
HAVE_DUMPCAP = shutil.which("dumpcap") is not None
needs_tshark = pytest.mark.skipif(not HAVE_TSHARK, reason="tshark not installed")
needs_dumpcap = pytest.mark.skipif(not (HAVE_TSHARK and HAVE_DUMPCAP),
                                   reason="tshark/dumpcap not installed")

LAB_DNS = {"lab.strangertalk.test": [g.APP, g.APP6], "legacy.strangertalk.test": [g.LEGACY],
           "old.strangertalk.test": [g.OLD]}

GETSTATS = [
    {"id": "T1", "type": "transport", "timestamp": 1764100000000, "dtlsState": "connected",
     "iceState": "connected", "selectedCandidatePairId": "CP1"},
    {"id": "L1", "type": "local-candidate", "transportId": "T1", "candidateType": "srflx",
     "protocol": "udp", "address": g.PUBLIC, "port": 54321},
    {"id": "L2", "type": "local-candidate", "transportId": "T1", "candidateType": "relay",
     "protocol": "udp", "address": g.RELAYED, "port": 49152, "relayProtocol": "udp"},
    {"id": "R1", "type": "remote-candidate", "transportId": "T1", "candidateType": "srflx",
     "protocol": "udp", "address": g.PEER, "port": 50000},
    {"id": "CP1", "type": "candidate-pair", "transportId": "T1", "localCandidateId": "L1",
     "remoteCandidateId": "R1", "state": "succeeded", "nominated": True, "bytesSent": 5000,
     "bytesReceived": 5000},
]


# ----------------------------------------------------------------------------- file validation

def test_pcapfile_formats_and_errors(tmp_path: Path) -> None:
    cap = g.lab_scenario()
    ng = pcapfile.inspect(g.write(tmp_path / "a.pcapng", cap.pcapng()))
    assert (ng.format, ng.packets, ng.truncated, ng.link_types) == ("pcapng", 92, False,
                                                                   ["ethernet"])
    assert ng.first_ts == pytest.approx(cap.packets[0][0], abs=1e-5)
    pc = pcapfile.inspect(g.write(tmp_path / "a.pcap", cap.pcap()))
    assert (pc.format, pc.packets, pc.truncated) == ("pcap", 92, False)
    cut = pcapfile.inspect(g.write(tmp_path / "cut.pcapng", cap.pcapng()[:-37]))
    assert cut.truncated and cut.packets == 91 and cut.warnings
    cut2 = pcapfile.inspect(g.write(tmp_path / "cut.pcap", cap.pcap()[:-10]))
    assert cut2.truncated and cut2.packets == 91
    for name, data, msg in [("empty", b"", "too short"), ("junk", b"hello world, not pcap",
                                                           "unknown magic"),
                            ("gz", gzip.compress(cap.pcapng()), "gzip")]:
        with pytest.raises(pcapfile.InvalidCapture, match=msg):
            pcapfile.inspect(g.write(tmp_path / name, data))


def test_scope_filter_is_built_only_from_validated_addresses() -> None:
    ips = [parse_ip(a) for a in ("198.51.100.10", "2001:db8::10")]
    bpf = build_bpf([i for i in ips if i], include_dns=False, include_stun=False)
    assert bpf == "host 198.51.100.10 or host 2001:db8::10"
    full = build_bpf([i for i in ips if i], include_dns=True, include_stun=True)
    assert "port 53" in full and "udp[12:4] = 0x2112a442" in full and "ip6[52:4]" in full
    assert parse_ip("198.51.100.10 or port 22") is None  # injection attempts never parse
    assert target_host("https://lab.strangertalk.test:8443/x") == "lab.strangertalk.test"
    assert target_host("turn:relay.example.test:3478?transport=udp") == "relay.example.test"


def test_capture_scope_respects_authorized_ports(client, runtime, tmp_path) -> None:
    """A host authorized only for some ports is captured only on them; any-port authorizations
    on shared addresses (loopback/private) are flagged, because other local services share them."""
    p = client.post("/api/projects", json={"name": "ports", "description": ""}).json()
    authorize(client, p["id"], host_patterns=["127.0.0.1"], environment="lab", ports=[8811])
    plan = client.get(f"/api/projects/{p['id']}/capture-plan").json()
    assert plan["ports"] == {"127.0.0.1": [8811]} and not plan["warnings"]
    assert plan["filter"] == "(host 127.0.0.1 and (port 8811))"

    q = client.post("/api/projects", json={"name": "any", "description": ""}).json()
    authorize(client, q["id"], host_patterns=["127.0.0.1", "192.168.1.20"], environment="lab")
    plan = client.get(f"/api/projects/{q['id']}/capture-plan").json()
    assert plan["filter"] == "host 127.0.0.1 or host 192.168.1.20"
    assert len(plan["warnings"]) == 2 and "every service" in plan["warnings"][0]

    # the post-capture check honours the same ports (here on the synthetic lab scenario)
    from strangerx.capture import scopefilter as sf

    req = {"hosts": {"lab.strangertalk.test": [g.APP]}, "ports": {"lab.strangertalk.test": [443]}}
    pl = sf.plan_from_request(req)
    df = sf.display_filter(pl.addresses(), include_dns=False, include_stun=False,
                           ports=pl.address_ports())
    assert df == "(ip.addr == 198.51.100.10 && (tcp.port in {443} || udp.port in {443}))"
    with pytest.raises(Exception):  # noqa: B017 - any validation error
        sf.plan_from_request({"hosts": {"h": ["192.0.2.1"]}, "ports": {"h": ["22 or 1"]}})


# ----------------------------------------------------------------------------- import + analysis

def _lab_project(client, runtime):
    p = client.post("/api/projects", json={"name": "StrangerTalk lab", "description": ""}).json()
    authorize(client, p["id"], host_patterns=["*.strangertalk.test"], environment="lab")
    client.post(f"/api/projects/{p['id']}/targets",
                json={"name": "app", "base_url": "https://lab.strangertalk.test/"})
    ep = client.post("/api/endpoints", json={"label": "Device A", "consent": True,
                                             "project_id": p["id"]}).json()
    runtime.captures.resolver = lambda h: LAB_DNS.get(h, [])
    return p["id"], ep["id"]


def _wait(client, cid: str, field: str = "analysis_status", until=("done", "failed"),
          timeout: float = 60) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        c = client.get(f"/api/captures/{cid}").json()
        if c[field] in until:
            return c
        time.sleep(0.1)
    raise AssertionError(f"capture {cid} never reached {until}: {c}")


def _all_text(runtime) -> str:
    """Every stored row of every table plus every evidence blob that is not the pcap itself."""
    out = []
    with runtime.db.session() as s:
        for (name,) in s.execute(text("SELECT name FROM sqlite_master WHERE type='table'")):
            for row in s.execute(text(f'SELECT * FROM "{name}"')):
                out.append(json.dumps([str(v) for v in row]))
        for ev in s.scalars(select(Evidence)):
            if ev.kind != "pcap":
                out.append(runtime.store.read(ev).decode("utf-8", "replace"))
    return "\n".join(out)


@needs_tshark
def test_import_analysis_attribution_privacy_and_findings(client, runtime, tmp_path) -> None:
    pid, ep = _lab_project(client, runtime)
    r = client.post(f"/api/projects/{pid}/webrtc/import",
                    files={"file": ("stats.json", json.dumps(GETSTATS), "application/json")},
                    data={"kind": "getstats", "endpoint_id": ep, "label": "call 1"})
    assert r.status_code == 200, r.text
    data = g.lab_scenario().pcapng()
    r = client.post("/api/captures/import", data={"project_id": pid, "endpoint_id": ep},
                    files={"file": ("lab.pcapng", data, "application/octet-stream")})
    assert r.status_code == 201, r.text
    cap = _wait(client, r.json()["id"])
    assert cap["analysis_status"] == "done", cap["summary"]
    assert cap["status"] == "imported" and cap["packet_count"] == 92
    assert cap["file_info"]["format"] == "pcapng" and len(cap["file_info"]["sha256"]) == 64

    # the original file is immutable, encrypted evidence with the right hash
    with runtime.db.session() as s:
        ev = s.get(Evidence, cap["evidence_id"])
        assert ev.kind == "pcap" and ev.encrypted and runtime.store.read(ev) == data
        assert runtime.store.verify(ev)["ok"]

    flows = client.get(f"/api/captures/{cap['id']}/flows").json()
    by = {(f["server"], f["server_port"], f["transport"]): f for f in flows}
    app = by[(g.APP, 443, "tcp")]
    assert app["attribution"] == "in_scope" and app["scope_host"] == "lab.strangertalk.test"
    assert app["meta"]["tls"]["negotiated"] == "TLSv1.3"
    assert app["meta"]["tls"]["alpn_offered"] == ["h2", "http/1.1"]
    assert app["meta"]["tcp"]["retransmissions"] == 1 and app["meta"]["tcp"]["handshake_rtt_ms"]
    quic = by[(g.APP, 443, "udp")]
    assert quic["app_protocol"] == "quic" and quic["meta"]["tls"]["sni"] == [
        "lab.strangertalk.test"]
    assert by[(g.APP6, 443, "tcp")]["attribution"] == "in_scope"  # via the in-capture AAAA answer
    legacy = by[(g.LEGACY, 80, "tcp")]
    assert legacy["app_protocol"] == "http" and legacy["meta"]["http"]["status_codes"] == {"200": 1}
    assert by[(g.OLD, 443, "tcp")]["meta"]["tls"]["negotiated"] == "TLSv1"
    peer = by[(g.PEER, 50000, "udp")]
    assert peer["attribution"] == "webrtc_session"
    assert peer["meta"]["webrtc"]["path"] == "direct" and peer["meta"]["media"]["rtp_packets"] == 40
    assert peer["meta"]["webrtc"]["sessions"][0]["selected_pair"] is True
    turn = by[(g.TURN_SRV, 3478, "udp")]
    assert turn["attribution"] == "webrtc_session" and turn["app_protocol"] == "turn"
    stun = by[(g.STUN_SRV, 3478, "udp")]
    assert stun["attribution"] == "webrtc_unattributed" and "webrtc" not in stun["meta"]
    assert not any(g.OTHER_SITE in (f["server"], f["client"]) for f in flows)

    summary = cap["summary"]
    assert summary["out_of_scope"]["flows"] == 2 and summary["out_of_scope"]["dns_queries"] == 2
    assert summary["packets_analysed"] == 92 and summary["timeline"]["series"]

    page = client.get(f"/api/captures/{cap['id']}/packets", params={"limit": 5}).json()
    assert page["total"] > 5 and len(page["items"]) == 5
    dns_rows = client.get(f"/api/captures/{cap['id']}/packets",
                          params={"protocol": "DNS"}).json()["items"]
    assert {r["info"]["name"] for r in dns_rows} == {"lab.strangertalk.test"}

    # out-of-scope names, URL tokens and the TURN username are never stored
    everything = _all_text(runtime)
    for secret in (g.SECRET_NAME, "SECRETVALUE", g.TURN_USER, "user-42", g.OTHER_SITE):
        assert secret not in everything, secret

    with runtime.db.session() as s:
        found = {f.rule_id: f for f in s.scalars(select(Finding))}
    assert found["SIX-TLS-003"].status == "confirmed"
    assert found["SIX-TLS-003"].affected_asset == "tls://old.strangertalk.test:443"
    assert found["SIX-NET-001"].status == "confirmed"
    assert found["SIX-PRIV-031"].status == "potential"
    assert found["SIX-RTC-005"].status == "needs_verification"
    assert "call 1" in found["SIX-RTC-005"].description
    obs_keys = {o["key"] for o in client.get("/api/observations").json()} \
        if client.get("/api/observations").status_code == 200 else set()
    if obs_keys:
        assert {"capture.dns_plaintext", "capture.tls_metadata", "capture.http3_quic",
                "capture.turn_allocation", "capture.webrtc_media_path"} <= obs_keys

    # re-analysis replaces derived rows instead of duplicating them, findings are re-observed
    n_flows = len(flows)
    client.post(f"/api/captures/{cap['id']}/analyze")
    cap2 = _wait(client, cap["id"])
    assert cap2["analysis_status"] == "done"
    assert len(client.get(f"/api/captures/{cap['id']}/flows").json()) == n_flows
    with runtime.db.session() as s:
        assert len(s.scalars(select(Finding)).all()) == len(found)


@needs_tshark
def test_import_rejects_invalid_and_keeps_incomplete(client, runtime) -> None:
    pid, _ = _lab_project(client, runtime)
    with runtime.db.session() as s:
        before = s.query(Evidence).count()
    r = client.post("/api/captures/import", data={"project_id": pid},
                    files={"file": ("notes.txt", b"definitely not a capture", "text/plain")})
    assert r.status_code == 422 and r.json()["code"] == "invalid_capture"
    r = client.post("/api/captures/import", data={"project_id": pid},
                    files={"file": ("x.pcapng.gz", gzip.compress(g.lab_scenario().pcapng()),
                                    "application/gzip")})
    assert r.status_code == 422 and "decompress" in r.json()["hint"]
    with runtime.db.session() as s:
        assert s.query(Evidence).count() == before  # nothing stored for rejected files
    cut = g.lab_scenario().pcap()[:-50]
    r = client.post("/api/captures/import", data={"project_id": pid},
                    files={"file": ("cut.pcap", cut, "application/octet-stream")})
    assert r.status_code == 201, r.text
    cap = _wait(client, r.json()["id"])
    assert cap["analysis_status"] == "done"
    assert cap["error"]["code"] == "incomplete_capture" and cap["file_info"]["truncated"]
    assert cap["packet_count"] == 91


def test_capture_tools_missing_is_reported_not_faked(client, runtime) -> None:
    pid, _ = _lab_project(client, runtime)
    runtime.captures._tools = Tools(None, None, problems=["tshark not found on PATH"])
    runtime.captures._tools_at = time.monotonic()
    r = client.post("/api/captures", json={"project_id": pid, "interface": "en0"})
    assert r.status_code == 503 and r.json()["code"] == "capture_unavailable"
    r = client.post("/api/captures/import", data={"project_id": pid},
                    files={"file": ("a.pcapng", g.lab_scenario().pcapng(), "x")})
    cap = _wait(client, r.json()["id"], until=("done", "failed", "unavailable"))
    assert cap["analysis_status"] == "unavailable"
    diag = client.get("/api/diagnostics").json()
    assert {c["name"]: c["ok"] for c in diag["checks"]}["tshark"] is False


# ----------------------------------------------------------------------------- live capture

def _pipe_interface(runtime, tmp_path: Path) -> str:
    fifo = str(tmp_path / "lab-pipe")
    os.mkfifo(fifo)
    runtime.captures.interfaces_fn = lambda _d: [{"name": fifo, "friendly_name": "test pipe",
                                                  "addresses": [], "loopback": False,
                                                  "extcap": False}]
    runtime.captures.access_fn = lambda _d, _i: {"ok": True}
    return fifo


def _feed(fifo: str, data_frames, hold: float) -> threading.Thread:
    def run() -> None:
        with open(fifo, "wb") as fh:  # blocks until dumpcap opens the pipe
            cap = g.Capture()
            fh.write(cap.pcap()[:24])
            for ts, frame in data_frames:
                import struct
                fh.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(frame),
                                     len(frame)) + frame)
                fh.flush()
                time.sleep(0.005)
            time.sleep(hold)  # keep the pipe open: the capture only ends when stopped
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


@needs_dumpcap
def test_live_capture_enforces_scope_filter_and_stops(client, runtime, tmp_path) -> None:
    pid, _ = _lab_project(client, runtime)
    fifo = _pipe_interface(runtime, tmp_path)
    plan = client.get(f"/api/projects/{pid}/capture-plan").json()
    assert plan["available_hosts"] == ["lab.strangertalk.test"]
    assert plan["filter"] == f"host {g.APP} or host {g.APP6}"
    assert plan["wildcards"] == ["*.strangertalk.test"]
    r = client.get(f"/api/projects/{pid}/capture-plan", params={"hosts": "news.example.org"})
    assert r.status_code == 403
    r = client.post("/api/captures", json={"project_id": pid, "interface": "/etc/passwd"})
    assert r.status_code == 422  # only interfaces dumpcap lists

    feeder = _feed(fifo, g.lab_scenario().packets, hold=30)
    r = client.post("/api/captures", json={"project_id": pid, "interface": fifo,
                                           "duration_s": 120, "max_mb": 5, "label": "lab run"})
    assert r.status_code == 201, r.text
    cid = r.json()["id"]
    assert r.json()["status"] == "running"
    time.sleep(1.5)
    r = client.post(f"/api/captures/{cid}/stop")
    assert r.status_code == 200 and r.json()["status"] == "stopped", r.json()
    cap = _wait(client, cid)
    # only the app's packets were written: the filter is enforced by dumpcap itself
    flows = client.get(f"/api/captures/{cid}/flows").json()
    servers = {f["server"] for f in flows}
    assert servers <= {g.APP, g.APP6}, servers
    assert cap["packet_count"] == sum(f["packets"] for f in flows) > 0
    assert cap["summary"]["out_of_scope"]["flows"] == 0
    with runtime.db.session() as s:
        row = s.get(Capture, cid)
        assert row.request["limits"]["duration_s"] == 120 and row.capture_filter == plan["filter"]
        enf = row.request["scope_enforcement"]
        # a pipe ignores capture filters, so the post-capture check removed the rest
        assert enf["applied"] and enf["packets_removed"] > 0
        assert enf["packets_kept"] == cap["packet_count"]
    assert not list((runtime.settings.data_dir / "captures").glob("cap_*"))  # no plaintext left
    events = [e["kind"] for e in client.get("/api/events", params={"limit": 200}).json()]
    assert {"capture.started", "capture.stopped", "capture.analyzed"} <= set(events)
    actions = [a["action"] for a in client.get("/api/audit").json()]
    assert {"capture.started", "capture.stop_requested", "capture.finished"} <= set(actions)
    feeder.join(0)


@needs_dumpcap
def test_live_capture_permission_denied_is_explained(client, runtime, tmp_path) -> None:
    pid, _ = _lab_project(client, runtime)
    _pipe_interface(runtime, tmp_path)
    fifo = runtime.captures.interfaces_fn("")[0]["name"]
    runtime.captures.access_fn = lambda _d, i: {
        "ok": False, "code": "capture_permission_denied",
        "message": "this user may not capture on the interface", "hint": "install ChmodBPF"}
    r = client.post("/api/captures", json={"project_id": pid, "interface": fifo})
    assert r.status_code == 403 and r.json()["code"] == "capture_permission_denied"
    assert r.json()["hint"] == "install ChmodBPF"
    with runtime.db.session() as s:
        assert s.query(Capture).count() == 0


def test_real_interface_access_check_reports_permissions(runtime) -> None:
    if not HAVE_DUMPCAP:
        pytest.skip("dumpcap not installed")
    names = [i["name"] for i in runtime.captures.interfaces()]
    assert names, "dumpcap listed no interfaces"
    res = runtime.captures.check_interface("lo0" if "lo0" in names else names[0])
    assert res["ok"] or (res["code"] in ("capture_permission_denied", "capture_unavailable")
                         and res["hint"])


@needs_tshark
def test_recovery_ingests_interrupted_capture(runtime, tmp_path) -> None:
    from strangerx.core.ids import new_id

    with runtime.db.session() as s:
        cid = new_id("cap")
        s.add(Capture(id=cid, source="live", label="orphan", interface="en0", status="running",
                      request={"hosts": {"lab.strangertalk.test": [g.APP]}}))
        s.commit()
    partial = g.lab_scenario().pcapng()[:-200]
    (runtime.captures.work / f"{cid}.pcapng").write_bytes(partial)
    runtime.captures.recover()
    deadline = time.time() + 30
    while time.time() < deadline:
        with runtime.db.session() as s:
            c = s.get(Capture, cid)
            if c.analysis_status in ("done", "failed"):
                break
        time.sleep(0.1)
    with runtime.db.session() as s:
        c = s.get(Capture, cid)
        assert c.status == "interrupted" and c.evidence_id and c.analysis_status == "done"
        assert c.request["scope_enforcement"]["source_incomplete"]
        assert c.error["code"] == "interrupted"
        assert 0 < c.packet_count < 92
    assert not (runtime.captures.work / f"{cid}.pcapng").exists()
