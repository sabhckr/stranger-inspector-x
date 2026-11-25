from __future__ import annotations

from pathlib import Path

from tests.integration.conftest import authorize

FX = Path(__file__).parent.parent / "fixtures" / "webrtc"


def _target(client, pid, url="https://app.example.test/"):
    r = client.post(f"/api/projects/{pid}/targets", json={"name": "web", "base_url": url})
    assert r.status_code == 201, r.text
    return r.json()


def _assess(client, pid, tid, modules):
    r = client.post(f"/api/projects/{pid}/assessments",
                    json={"name": "run", "modules": modules, "target_ids": [tid]})
    assert r.status_code == 201, r.text
    return r.json()


def test_http_surface_end_to_end(client, project):
    pid = project["id"]
    authorize(client, pid)
    t = _target(client, pid)
    a = _assess(client, pid, t["id"], ["http_surface"])
    r = client.post(f"/api/assessments/{a['id']}/start?wait=true")
    assert r.status_code == 200, r.text
    run = r.json()
    assert run["status"] == "completed", run
    [task] = run["tasks"]
    assert task["status"] == "ok" and task["summary"]["new_findings"] > 0

    findings = client.get("/api/findings", params={"project_id": pid}).json()
    rules = {f["rule_id"]: f for f in findings}
    for expected in ("SIX-HTTP-001", "SIX-HTTP-010", "SIX-HTTP-020", "SIX-COOK-001",
                     "SIX-COOK-002", "SIX-HTTP-041", "SIX-DISC-001"):
        assert expected in rules, sorted(rules)
    # Every finding has evidence, false-positive notes, remediation and reproduction.
    for f in findings:
        assert f["evidence_ids"], f["rule_id"]
        assert f["remediation"] and f["reproduction"] and f["impact"]
    # Non-direct rules are never auto-confirmed.
    assert rules["SIX-COOK-002"]["status"] == "potential"
    assert rules["SIX-HTTP-001"]["status"] == "confirmed"

    # Secret cookie values never reach evidence.
    for ev in client.get("/api/evidence", params={"assessment_id": a["id"]}).json():
        body = client.get(f"/api/evidence/{ev['id']}/content").content
        assert b"secretvalue123" not in body
        assert client.post(f"/api/evidence/{ev['id']}/verify").json()["ok"]

    # Events were persisted in order for the timeline.
    kinds = [e["kind"] for e in client.get("/api/events", params={"assessment_id": a["id"]}).json()]
    assert "assessment.started" in kinds and "assessment.finished" in kinds
    assert "finding.created" in kinds

    # Re-running does not duplicate findings; it re-observes them.
    a2 = _assess(client, pid, t["id"], ["http_surface"])
    client.post(f"/api/assessments/{a2['id']}/start?wait=true")
    again = client.get("/api/findings", params={"project_id": pid}).json()
    assert len(again) == len(findings)
    detail = client.get(f"/api/findings/{rules['SIX-HTTP-001']['id']}").json()
    assert len(detail["observations"]) == 2 and len(detail["evidence"]) == 2

    # Timestamps are always timezone-aware UTC (SQLite drops tzinfo; UTCDateTime restores it).
    assert detail["created_at"].endswith(("Z", "+00:00"))

    ov = client.get("/api/overview", params={"project_id": pid}).json()
    assert ov["confirmed_findings"] >= 1 and ov["evidence_count"] > 0
    assert client.get("/api/audit/verify").json()["ok"]


def test_preflight_denies_out_of_scope_target(client, project):
    pid = project["id"]
    authorize(client, pid)
    t = _target(client, pid, "https://other.example.test/")
    a = _assess(client, pid, t["id"], ["http_surface"])
    r = client.post(f"/api/assessments/{a['id']}/start")
    assert r.status_code == 403
    assert r.json()["code"] == "scope_violation" and r.json()["hint"]
    assert client.get(f"/api/assessments/{a['id']}").json()["status"] == "created"


def test_active_module_requires_active_authorization(client, project):
    pid = project["id"]
    auth = authorize(client, pid)
    t = _target(client, pid)
    a = _assess(client, pid, t["id"], ["cors_probe"])
    r = client.post(f"/api/assessments/{a['id']}/start")
    assert r.status_code == 403 and r.json()["code"] == "intrusiveness_denied"
    client.post(f"/api/authorizations/{auth['id']}/revoke")
    authorize(client, pid, max_intrusiveness="active")
    r = client.post(f"/api/assessments/{a['id']}/start?wait=true")
    assert r.json()["status"] == "completed"
    f = client.get("/api/findings", params={"project_id": pid}).json()
    cors = [x for x in f if x["rule_id"] == "SIX-CORS-002"]
    assert cors and cors[0]["status"] == "needs_verification" and cors[0]["severity"] == "high"


def test_intrusive_production_authorization_rejected(client, project):
    r = client.post(f"/api/projects/{project['id']}/authorizations", json={
        "host_patterns": ["app.example.test"], "environment": "production",
        "max_intrusiveness": "intrusive", "authorized_by": "x", "statement": "long enough text"})
    assert r.status_code == 422


def test_too_broad_authorization_rejected(client, project):
    r = client.post(f"/api/projects/{project['id']}/authorizations", json={
        "host_patterns": ["*"], "environment": "lab", "authorized_by": "x",
        "statement": "long enough text"})
    assert r.status_code == 422


def test_out_of_scope_redirect_recorded_not_followed(client, project, runtime):
    pid = project["id"]
    authorize(client, pid)
    t = _target(client, pid, "https://app.example.test/start")
    a = _assess(client, pid, t["id"], ["http_surface"])
    client.post(f"/api/assessments/{a['id']}/start?wait=true")
    obs = client.get("/api/observations", params={"assessment_id": a["id"]}).json()
    blocked = [o for o in obs if o["key"] == "redirect.out_of_scope"]
    assert blocked and "evil.example.net" in blocked[0]["detail"]
    evs = client.get("/api/evidence", params={"assessment_id": a["id"]}).json()
    assert not any("evil.example.net" in e["description"] for e in evs)


def test_csrf_header_required(client, runtime):
    from fastapi.testclient import TestClient

    from strangerx.api.app import create_app
    with TestClient(create_app(runtime.settings, runtime)) as bare:
        r = bare.post("/api/projects", json={"name": "x"})
        assert r.status_code == 403 and r.json()["code"] == "csrf_header_missing"
        assert bare.get("/api/health").status_code == 200


def test_untrusted_host_header_rejected(client):
    r = client.get("/api/health", headers={"host": "attacker.example"})
    assert r.status_code == 400


def test_websocket_rejects_foreign_origin_and_streams_events(client, project):
    import pytest
    from starlette.websockets import WebSocketDisconnect
    with pytest.raises(WebSocketDisconnect), \
            client.websocket_connect("/api/events/ws",
                                     headers={"origin": "https://evil.example"}) as ws:
        ws.receive_json()
    with client.websocket_connect("/api/events/ws",
                                  headers={"origin": "http://localhost:5173"}) as ws:
        assert ws.receive_json()["type"] == "hello"
        client.post(f"/api/projects/{project['id']}/webrtc/import",
                    files={"file": ("s.json", (FX / "getstats_direct_chrome.json").read_bytes())},
                    data={"kind": "getstats"})
        seen = []
        for _ in range(6):
            msg = ws.receive_json()
            seen.append((msg["event"]["channel"], msg["event"]["kind"]))
            if msg["event"]["channel"] == "finding":
                break
        assert ("finding", "finding.created") in seen


def test_webrtc_import_and_verification(client, project):
    pid = project["id"]
    dev = client.post("/api/endpoints", json={"label": "Device A", "consent": True,
                                              "project_id": pid}).json()
    r = client.post(f"/api/projects/{pid}/webrtc/import",
                    files={"file": ("a.json", (FX / "getstats_direct_chrome.json").read_bytes())},
                    data={"kind": "getstats", "endpoint_id": dev["id"], "label": "Device A call"})
    assert r.status_code == 200, r.text
    res = r.json()
    [sid] = res["session_ids"]
    s = client.get(f"/api/webrtc/sessions/{sid}").json()
    assert s["summary"]["selected_pair"]["path"] == "direct"
    assert sum(1 for p in s["pairs"] if p["selected"]) == 1
    remote = [c for c in s["candidates"] if c["side"] == "remote"]
    assert all("remote_peer" in c["visible_to"] for c in remote)
    ev = client.get(f"/api/evidence/{res['evidence_id']}").json()
    assert ev["encrypted"] is True
    findings = client.get("/api/findings", params={"project_id": pid}).json()
    rtc1 = next(f for f in findings if f["rule_id"] == "SIX-RTC-001")
    assert rtc1["status"] == "needs_verification" and rtc1["endpoint_id"] == dev["id"]
    v = client.post(f"/api/findings/{rtc1['id']}/verifications", json={
        "method": "cross_device", "result": "confirmed", "actor": "owner",
        "notes": "Device B's public IP matched the remote srflx candidate."})
    assert v.status_code == 201
    assert client.get(f"/api/findings/{rtc1['id']}").json()["status"] == "confirmed"


def test_webrtc_import_bad_input_is_actionable(client, project):
    r = client.post(f"/api/projects/{project['id']}/webrtc/import",
                    files={"file": ("x.json", b"{nope")}, data={"kind": "getstats"})
    assert r.status_code == 422 and r.json()["hint"]
    r = client.post(f"/api/projects/{project['id']}/webrtc/import",
                    files={"file": ("x.sdp", b"hello")}, data={"kind": "sdp"})
    assert r.status_code == 422


def test_sdp_import_stores_redacted(client, project):
    r = client.post(f"/api/projects/{project['id']}/webrtc/import",
                    files={"file": ("o.sdp", (FX / "offer_local.sdp").read_bytes())},
                    data={"kind": "sdp", "sdp_side": "local"})
    assert r.status_code == 200, r.text
    body = client.get(f"/api/evidence/{r.json()['evidence_id']}/content").content
    assert b"supersecretpasswordvalue" not in body


def test_endpoint_requires_consent(client):
    assert client.post("/api/endpoints", json={"label": "B", "consent": False}).status_code == 422


def test_evidence_content_never_served_as_html(client, project):
    authorize(client, project["id"])
    t = _target(client, project["id"])
    a = _assess(client, project["id"], t["id"], ["http_surface"])
    client.post(f"/api/assessments/{a['id']}/start?wait=true")
    html = [e for e in client.get("/api/evidence").json() if e["media_type"] == "text/html"][0]
    r = client.get(f"/api/evidence/{html['id']}/content")
    assert r.headers["content-type"] == "application/octet-stream"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "sandbox" in r.headers["content-security-policy"]


def test_diagnostics(client):
    d = client.get("/api/diagnostics").json()
    names = {c["name"]: c for c in d["checks"]}
    assert names["database"]["ok"] and names["audit_chain"]["ok"]
    assert "tshark" in names  # reported either way, never faked
