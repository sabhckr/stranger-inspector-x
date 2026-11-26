"""Agent packet capture: chunked upload, integrity checks, scope enforcement and analysis.

The fake agent streams the synthetic lab scenario (tests/support/pcapgen.py) exactly as
six_agent does: base64 ``chunk`` messages first, then a ``result`` carrying size and SHA-256.
"""

from __future__ import annotations

import base64
import hashlib
import shutil

import pytest

from strangerx.db.models import Capture, Evidence
from tests.integration.test_agents import ALL, FakeAgent, _code, _job, _job_status, _wait, gw  # noqa: F401
from tests.integration.test_captures import _lab_project
from tests.integration.test_captures import _wait as _wait_cap
from tests.support import pcapgen as g

needs_tshark = pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed")
CHUNK = 4096


def _pair(client, gw, pid, runtime):  # noqa: F811
    a = FakeAgent(runtime.agents.tls.fingerprint)
    with gw.websocket_connect("/agent/v1/ws") as ws:
        assert a.enroll(ws, _code(client, pid)["code"], ALL)["type"] == "welcome"
    return a


def _stream(ws, job_id: str, data: bytes, *, order=None, tamper_sha=False, resolved=None):
    parts = [data[i:i + CHUNK] for i in range(0, len(data), CHUNK)] or [b""]
    seqs = order or list(range(len(parts)))
    for n, seq in enumerate(seqs):
        ws.send_json({"type": "chunk", "id": job_id, "seq": seq, "last": n == len(seqs) - 1,
                      "data": base64.b64encode(parts[seq]).decode()})
    sha = hashlib.sha256(data).hexdigest()
    ws.send_json({"type": "result", "id": job_id, "ok": True, "data": {
        "interface": "en0", "filter": "host 198.51.100.10", "include_stun": True,
        "duration_s": 5, "max_kb": 500, "elapsed_s": 5.0,
        "resolved": resolved if resolved is not None else {
            "lab.strangertalk.test": [g.APP, g.APP6], "legacy.strangertalk.test": [g.LEGACY]},
        "file": {"sha256": "0" * 64 if tamper_sha else sha, "size": len(data),
                 "chunks": len(parts)}}})


@needs_tshark
def test_agent_capture_upload_is_verified_scoped_and_analysed(client, gw, runtime) -> None:  # noqa: F811
    pid, _ = _lab_project(client, runtime)
    a = _pair(client, gw, pid, runtime)
    data = g.lab_scenario().pcapng()
    params = {"hosts": ["lab.strangertalk.test", "legacy.strangertalk.test"], "duration_s": 5,
              "max_kb": 500, "include_stun": True}
    # out-of-scope hosts are refused before anything reaches the device
    r = _job(client, a.agent_id, "capture.packets", {**params, "hosts": ["news.example.org"]})
    assert r.status_code == 403, r.text
    with gw.websocket_connect("/agent/v1/ws") as ws:
        assert a.auth(ws)["type"] == "welcome"
        # a chunk for a job that was never sent is ignored
        ws.send_json({"type": "chunk", "id": "job_unknown", "seq": 0, "last": True, "data": "AA=="})

        job = _job(client, a.agent_id, "capture.packets", params)
        assert job.status_code == 201, job.text
        task = ws.receive_json()
        assert task["op"] == "capture.packets" and task["params"]["hosts"] == params["hosts"]
        assert task["params"]["ports"] == {}  # the lab authorization allows any port
        _stream(ws, task["id"], data, resolved={
            "lab.strangertalk.test": [g.APP, g.APP6, "not-an-ip; rm -rf /"],
            "legacy.strangertalk.test": [g.LEGACY]})
        done = _wait(lambda: (j := _job_status(client, a.agent_id, task["id"]))["status"]
                     in ("done", "failed") and j, timeout=30)
        assert done["status"] == "done", done
        cid = done["result"]["capture_id"]

        # tampered hash -> rejected, nothing stored
        with runtime.db.session() as s:
            n_caps = s.query(Capture).count()
        j2 = _job(client, a.agent_id, "capture.packets", params).json()
        t2 = ws.receive_json()
        _stream(ws, t2["id"], data, tamper_sha=True)
        bad = _wait(lambda: (j := _job_status(client, a.agent_id, j2["id"]))["status"] == "failed"
                    and j, timeout=30)
        assert bad["error"]["code"] == "upload_rejected" and "SHA-256" in bad["error"]["message"]

        # out-of-order chunks -> rejected
        j3 = _job(client, a.agent_id, "capture.packets", params).json()
        t3 = ws.receive_json()
        n = -(-len(data) // CHUNK)
        _stream(ws, t3["id"], data, order=[1, 0, *range(2, n)])
        bad = _wait(lambda: (j := _job_status(client, a.agent_id, j3["id"]))["status"] == "failed"
                    and j, timeout=30)
        assert "out of order" in bad["error"]["message"]

        # larger than the job allows -> rejected
        j4 = _job(client, a.agent_id, "capture.packets", {**params, "max_kb": 64}).json()
        t4 = ws.receive_json()
        _stream(ws, t4["id"], data + b"\0" * (140 * 1024))
        bad = _wait(lambda: (j := _job_status(client, a.agent_id, j4["id"]))["status"] == "failed"
                    and j, timeout=30)
        assert "size limit" in bad["error"]["message"]
        with runtime.db.session() as s:
            assert s.query(Capture).count() == n_caps

    cap = _wait_cap(client, cid)
    assert cap["source"] == "agent" and cap["analysis_status"] == "done", cap
    assert cap["endpoint_id"] == client.get(f"/api/agents/{a.agent_id}").json()["endpoint_id"]
    enf = cap["request"]["scope_enforcement"]
    # STUN/TURN to the relay and the out-of-scope site/DNS were in the file the device sent:
    # only the named hosts (and STUN messages) were kept
    assert enf["applied"] and enf["packets_removed"] > 0 and enf["packets_captured"] == 92
    assert cap["request"]["hosts"]["lab.strangertalk.test"] == [g.APP, g.APP6]
    assert cap["request"]["agent_job_id"] == task["id"]
    assert cap["request"]["device_file"] == {"sha256": hashlib.sha256(data).hexdigest(),
                                             "size": len(data), "integrity": "verified"}
    with runtime.db.session() as s:
        ev = s.get(Evidence, cap["evidence_id"])
        assert ev.kind == "pcap" and ev.encrypted
    flows = client.get(f"/api/captures/{cid}/flows").json()
    assert flows and all(f["server"] != g.OTHER_SITE for f in flows)
    assert not list(runtime.captures.work.glob("agent-*.part"))  # no plaintext upload left


def test_agent_capture_is_opt_in_and_partial_uploads_are_dropped(client, gw, runtime) -> None:  # noqa: F811
    pid, _ = _lab_project(client, runtime)
    a = FakeAgent(runtime.agents.tls.fingerprint)
    caps = [c for c in ALL if c != "capture.packets"]
    with gw.websocket_connect("/agent/v1/ws") as ws:
        assert a.enroll(ws, _code(client, pid)["code"], caps)["type"] == "welcome"
    r = _job(client, a.agent_id, "capture.packets", {"hosts": ["lab.strangertalk.test"]})
    assert r.status_code in (409, 422), r.text  # the device did not enable it

    b = _pair(client, gw, pid, runtime)
    with gw.websocket_connect("/agent/v1/ws") as ws:
        assert b.auth(ws)["type"] == "welcome"
        _job(client, b.agent_id, "capture.packets", {"hosts": ["lab.strangertalk.test"]})
        t = ws.receive_json()
        ws.send_json({"type": "chunk", "id": t["id"], "seq": 0, "last": False,
                      "data": base64.b64encode(b"\x0a\x0d\x0d\x0a").decode()})
        _wait(lambda: list(runtime.captures.work.glob("agent-*.part")))
    _wait(lambda: not list(runtime.captures.work.glob("agent-*.part")))  # dropped on disconnect
