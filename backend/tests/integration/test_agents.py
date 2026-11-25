"""Agent pairing, authentication, job dispatch and result handling over the real gateway app."""

from __future__ import annotations

import base64
import time
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from strangerx.agents.gateway import create_gateway_app
from strangerx.agents.ops import OPS
from strangerx.agents.protocol import auth_message
from strangerx.core.ids import utcnow
from strangerx.db.models import AgentJob, EnrollmentCode, NetworkInterface
from tests.integration.conftest import authorize

ALL = sorted(OPS)
CONSENT = {"accepted": True, "statement": "I own this device and allow these diagnostics.",
           "accepted_at": "2026-11-25T10:00:00Z"}


class FakeAgent:
    """Speaks the agent protocol with a real Ed25519 key, like six_agent does."""

    def __init__(self, fingerprint: str) -> None:
        self.key = Ed25519PrivateKey.generate()
        self.fp = fingerprint
        self.pub = base64.b64encode(self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
        self.agent_id: str | None = None

    def sign(self, purpose: str, nonce: str, agent_id: str = "") -> str:
        return base64.b64encode(self.key.sign(auth_message(purpose, nonce, agent_id, self.fp))).decode()

    def enroll(self, ws, code: str, caps=ALL, consent=CONSENT, signer=None):
        nonce = ws.receive_json()["nonce"]
        ws.send_json({"type": "enroll", "code": code, "public_key": self.pub,
                      "signature": (signer or self).sign("enroll", nonce),
                      "device": {"hostname": "device-a", "platform": "darwin",
                                 "os_version": "macOS 26", "agent_version": "0.1.0"},
                      "capabilities": caps, "consent": consent})
        msg = ws.receive_json()
        if msg["type"] == "welcome":
            self.agent_id = msg["agent_id"]
        return msg

    def auth(self, ws, caps=ALL):
        nonce = ws.receive_json()["nonce"]
        ws.send_json({"type": "auth", "agent_id": self.agent_id,
                      "signature": self.sign("auth", nonce, self.agent_id or ""),
                      "device": {"agent_version": "0.1.0"}, "capabilities": caps})
        return ws.receive_json()


@pytest.fixture
def gw(runtime):
    runtime.agents.gateway_urls = ["wss://127.0.0.1:8743/agent/v1/ws"]
    with TestClient(create_gateway_app(runtime.agents)) as c:
        yield c


def _code(client, project_id, label="Device A"):
    r = client.post("/api/agents/enrollments", json={"project_id": project_id, "label": label})
    assert r.status_code == 201, r.text
    return r.json()


def _wait(fn, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(0.05)
    raise AssertionError("condition not met in time")


def _job(client, agent_id, op, params=None):
    r = client.post(f"/api/agents/{agent_id}/jobs", json={"op": op, "params": params or {}})
    return r


def _job_status(client, agent_id, job_id):
    return next(j for j in client.get(f"/api/agents/{agent_id}/jobs").json() if j["id"] == job_id)


def test_enrollment_and_reconnect(client, gw, project, runtime):
    enr = _code(client, project["id"])
    assert enr["code"] in enr["enrollment_string"] or enr["enrollment_string"].startswith("SIX1-")
    assert enr["fingerprint"] == runtime.agents.tls.fingerprint
    assert enr["command"].startswith("six-agent enroll 'SIX1-")
    with runtime.db.session() as s:  # only the hash is stored
        row = s.get(EnrollmentCode, enr["id"])
        assert enr["code"] not in (row.code_hash, row.endpoint_label)
    assert [e["id"] for e in client.get("/api/agents/enrollments").json()] == [enr["id"]]

    a = FakeAgent(runtime.agents.tls.fingerprint)
    with gw.websocket_connect("/agent/v1/ws") as ws:
        welcome = a.enroll(ws, enr["code"])
        assert welcome["type"] == "welcome" and welcome["agent_id"].startswith("agt_")
        agents = client.get("/api/agents", params={"project_id": project["id"]}).json()
        assert agents[0]["connected"] is True and agents[0]["endpoint_label"] == "Device A"
        assert agents[0]["capabilities"] == ALL
        assert agents[0]["consent"]["statement"].startswith("I own this device")
        assert client.get("/api/overview").json()["connected_agents"] == 1
    _wait(lambda: client.get(f"/api/agents/{a.agent_id}").json()["connected"] is False)
    dev = next(d for d in client.get("/api/endpoints").json() if d["label"] == "Device A")
    assert dev["consent_recorded_at"]
    assert client.get("/api/agents/enrollments").json() == []

    # The same key re-authenticates; a code can never be used twice.
    with gw.websocket_connect("/agent/v1/ws") as ws:
        assert a.auth(ws)["type"] == "welcome"
    with gw.websocket_connect("/agent/v1/ws") as ws:
        msg = FakeAgent(a.fp).enroll(ws, enr["code"])
        assert msg == {"type": "error", "code": "code_used",
                       "message": "this enrollment code was already used or cancelled"}
    kinds = {e["action"] for e in client.get("/api/audit").json()}
    assert {"agent.enrollment_created", "agent.enrolled", "agent.connected"} <= kinds
    assert client.get("/api/audit/verify").json()["ok"] is True


def test_enrollment_rejections(client, gw, project, runtime):
    fp = runtime.agents.tls.fingerprint
    # Expired code.
    enr = _code(client, project["id"])
    with runtime.db.session() as s:
        s.get(EnrollmentCode, enr["id"]).expires_at = utcnow() - timedelta(seconds=1)
        s.commit()
    with gw.websocket_connect("/agent/v1/ws") as ws:
        assert FakeAgent(fp).enroll(ws, enr["code"])["code"] == "code_expired"
    # Signature by a different key than the one being enrolled.
    enr = _code(client, project["id"])
    with gw.websocket_connect("/agent/v1/ws") as ws:
        assert FakeAgent(fp).enroll(ws, enr["code"], signer=FakeAgent(fp))["code"] == "bad_signature"
    # Signature bound to a different certificate (what a TLS interceptor would produce).
    with gw.websocket_connect("/agent/v1/ws") as ws:
        assert FakeAgent("00" * 32).enroll(ws, enr["code"])["code"] == "bad_signature"
    # No device-owner consent.
    with gw.websocket_connect("/agent/v1/ws") as ws:
        assert FakeAgent(fp).enroll(ws, enr["code"], consent={})["code"] == "consent_required"
    # Cancelled code.
    assert client.post(f"/api/agents/enrollments/{enr['id']}/cancel").json()["cancelled_at"]
    with gw.websocket_connect("/agent/v1/ws") as ws:
        assert FakeAgent(fp).enroll(ws, enr["code"])["code"] == "code_used"
    # Unknown code, unknown agent.
    with gw.websocket_connect("/agent/v1/ws") as ws:
        assert FakeAgent(fp).enroll(ws, "AAAA-BBBB")["code"] == "invalid_code"
    ghost = FakeAgent(fp)
    ghost.agent_id = "agt_doesnotexist"
    with gw.websocket_connect("/agent/v1/ws") as ws:
        assert ghost.auth(ws)["code"] == "unknown_agent"
    # Browsers (which always send Origin) cannot open the agent channel.
    with pytest.raises(WebSocketDisconnect), \
            gw.websocket_connect("/agent/v1/ws", headers={"origin": "https://evil.example"}) as ws:
        ws.receive_json()
    # Repeated failures from one address are rate-limited.
    for _ in range(10):
        with gw.websocket_connect("/agent/v1/ws") as ws:
            FakeAgent(fp).enroll(ws, "WRONG-CODE")
    good = _code(client, project["id"])
    with gw.websocket_connect("/agent/v1/ws") as ws:
        assert FakeAgent(fp).enroll(ws, good["code"])["code"] == "rate_limited"


def test_no_gateway_no_enrollment(client, project, runtime):
    runtime.agents.gateway_urls = []
    r = client.post("/api/agents/enrollments", json={"project_id": project["id"], "label": "X"})
    assert r.status_code == 409 and "gateway" in r.json()["message"]


def _paired(client, gw, project, runtime, caps=ALL, label="Device A"):
    a = FakeAgent(runtime.agents.tls.fingerprint)
    with gw.websocket_connect("/agent/v1/ws") as ws:
        assert a.enroll(ws, _code(client, project["id"], label)["code"], caps)["type"] == "welcome"
    return a


EUI64 = "2001:db8:10:20:021a:2bff:fe3c:4d5e"  # documentation prefix, MAC-derived interface id


def test_jobs_results_findings_and_separation(client, gw, project, runtime):
    a = _paired(client, gw, project, runtime)
    with gw.websocket_connect("/agent/v1/ws") as ws:
        assert a.auth(ws)["type"] == "welcome"
        job = _job(client, a.agent_id, "net.interfaces")
        assert job.status_code == 201, job.text
        task = ws.receive_json()
        assert task["type"] == "task" and task["op"] == "net.interfaces" and task["params"] == {}
        assert _job_status(client, a.agent_id, task["id"])["status"] == "sent"
        ws.send_json({"type": "result", "id": task["id"], "ok": True, "data": {"interfaces": [
            {"name": "en0", "is_up": True, "mtu": 1500, "mac_oui": "00:1a:2b:xx:xx:xx",
             "addresses": [{"family": "ipv4", "address": "192.168.1.23", "netmask": "255.255.255.0"},
                           {"family": "ipv6", "address": EUI64, "netmask": "ffff:ffff:ffff:ffff::"},
                           {"family": "ipv6", "address": "fe80::1%en0", "netmask": None}]}]}})
        done = _wait(lambda: (j := _job_status(client, a.agent_id, task["id"]))["status"] == "done" and j)
        assert done["evidence_id"]

        pj = _job(client, a.agent_id, "net.public_ip").json()
        t2 = ws.receive_json()
        assert t2["id"] == pj["id"] and t2["context"]["observed_ip"] == "testclient"
        ws.send_json({"type": "result", "id": t2["id"], "ok": True, "data": {"observations": []}})
        _wait(lambda: _job_status(client, a.agent_id, pj["id"])["status"] == "done")

        fj = _job(client, a.agent_id, "net.routes").json()
        t3 = ws.receive_json()
        ws.send_json({"type": "result", "id": t3["id"], "ok": False,
                      "error": {"code": "unsupported_platform", "message": "not on this OS"}})
        failed = _wait(lambda: (j := _job_status(client, a.agent_id, fj["id"]))["status"] == "failed" and j)
        assert failed["error"] == {"code": "unsupported_platform", "message": "not on this OS"}

    f = [x for x in client.get("/api/findings", params={"project_id": project["id"]}).json()
         if x["rule_id"] == "SIX-PRIV-020"]
    assert len(f) == 1 and f[0]["status"] == "potential" and f[0]["evidence_ids"]
    with runtime.db.session() as s:
        rows = s.query(NetworkInterface).all()
        assert rows[0].mac_redacted == "00:1a:2b:xx:xx:xx"
        assert {x["class"] for x in rows[0].addresses} == {"private", "public", "link_local"}
    ev = client.get(f"/api/evidence/{done['evidence_id']}").json()
    assert ev["kind"] == "agent_result" and ev["encrypted"] is True

    dev = client.get(f"/api/agents/{a.agent_id}").json()["endpoint_id"]
    view = client.get(f"/api/endpoints/{dev}/diagnostics").json()
    local = {x["address"] for x in view["device_local"]["addresses"]["data"]}
    assert "192.168.1.23" in local
    seen = view["observable_by_others"]["public_addresses"]
    assert [o["ip"] for o in seen["data"]] == ["testclient"] and seen["data"][0]["source"] == "controller"
    assert "remote_peer" in seen["visible_to"]
    assert "192.168.1.23" not in str(view["observable_by_others"])
    kinds = {e["kind"] for e in client.get("/api/events").json()}
    assert {"agent.job.done", "agent.job.failed", "agent.connected"} <= kinds


def test_job_validation(client, gw, project, runtime):
    a = _paired(client, gw, project, runtime, caps=["net.interfaces", "net.dns"])
    assert _job(client, a.agent_id, "shell.exec").status_code == 422
    r = _job(client, a.agent_id, "net.latency", {"url": "https://app.example.test/"})
    assert r.status_code == 422 and "disabled on this device" in r.json()["message"]
    assert _job(client, a.agent_id, "net.interfaces", {"x": 1}).status_code == 422
    r = _job(client, a.agent_id, "net.dns", {"hosts": ["app.example.test"]})
    assert r.status_code == 403  # nothing authorized yet
    authorize(client, project["id"])
    assert _job(client, a.agent_id, "net.dns", {"hosts": ["app.example.test"]}).status_code == 201
    assert _job(client, a.agent_id, "net.dns", {"hosts": ["evil.example.net"]}).status_code == 403
    b = _paired(client, gw, project, runtime, caps=ALL, label="Device B")
    assert _job(client, b.agent_id, "net.latency", {"url": "https://evil.example.net/"}).status_code == 403
    assert _job(client, b.agent_id, "net.latency",
                {"url": "https://app.example.test/", "samples": 50}).status_code == 422
    ok = _job(client, b.agent_id, "net.latency", {"url": "https://app.example.test/", "samples": 3})
    assert ok.status_code == 201 and ok.json()["status"] == "queued"  # B is offline


def test_offline_queue_expiry_and_foreign_results(client, gw, project, runtime):
    a = _paired(client, gw, project, runtime)
    b = _paired(client, gw, project, runtime, label="Device B")
    queued = _job(client, a.agent_id, "system.info").json()
    stale = _job(client, a.agent_id, "net.stats").json()
    assert queued["status"] == "queued"
    with runtime.db.session() as s:
        s.get(AgentJob, stale["id"]).expires_at = utcnow() - timedelta(seconds=1)
        s.commit()
    with gw.websocket_connect("/agent/v1/ws") as ws_b, gw.websocket_connect("/agent/v1/ws") as ws_a:
        assert b.auth(ws_b)["type"] == "welcome"
        assert a.auth(ws_a)["type"] == "welcome"
        task = ws_a.receive_json()  # delivered on connect
        assert task["id"] == queued["id"]
        # B answering A's job is ignored.
        ws_b.send_json({"type": "result", "id": task["id"], "ok": True, "data": {"os": "forged"}})
        time.sleep(0.3)
        assert _job_status(client, a.agent_id, queued["id"])["status"] == "sent"
        ws_a.send_json({"type": "result", "id": task["id"], "ok": True,
                        "data": {"os": "macOS", "os_version": "26.0", "arch": "arm64"}})
        _wait(lambda: _job_status(client, a.agent_id, queued["id"])["status"] == "done")
    exp = _job_status(client, a.agent_id, stale["id"])
    assert exp["status"] == "expired" and exp["error"]["code"] == "expired"


def test_revoke_disconnects_and_blocks(client, gw, project, runtime):
    a = _paired(client, gw, project, runtime)
    with gw.websocket_connect("/agent/v1/ws") as ws:
        assert a.auth(ws)["type"] == "welcome"
        pending = _job(client, a.agent_id, "system.info").json()
        assert ws.receive_json()["type"] == "task"
        r = client.post(f"/api/agents/{a.agent_id}/revoke").json()
        assert r["status"] == "revoked" and r["connected"] is False
        msg = ws.receive_json()
        assert msg["type"] == "error" and msg["code"] == "revoked"
        with pytest.raises(WebSocketDisconnect):
            ws.receive_json()
    assert _job_status(client, a.agent_id, pending["id"])["status"] == "cancelled"
    with gw.websocket_connect("/agent/v1/ws") as ws:
        assert a.auth(ws)["code"] == "revoked"
    assert _job(client, a.agent_id, "system.info").status_code == 409
    assert client.get("/api/overview").json()["connected_agents"] == 0


def test_repairing_a_device_replaces_the_old_agent(client, gw, project, runtime):
    a = _paired(client, gw, project, runtime)
    dev = client.get(f"/api/agents/{a.agent_id}").json()["endpoint_id"]
    r = client.post("/api/agents/enrollments", json={"project_id": project["id"], "endpoint_id": dev})
    b = FakeAgent(runtime.agents.tls.fingerprint)
    with gw.websocket_connect("/agent/v1/ws") as ws:
        assert b.enroll(ws, r.json()["code"])["endpoint_id"] == dev
    assert client.get(f"/api/agents/{a.agent_id}").json()["status"] == "replaced"
    with gw.websocket_connect("/agent/v1/ws") as ws:
        assert a.auth(ws)["code"] == "revoked"
