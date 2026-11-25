from __future__ import annotations

import json
from pathlib import Path

from tests.integration.conftest import authorize

FX = Path(__file__).parent.parent / "fixtures" / "webrtc"
PAGE = "https://app.example.test/room/42?token=supersecret"


def _pair(client, project_id, endpoint=True):
    ep = None
    if endpoint:
        ep = client.post("/api/endpoints", json={"label": "Device A", "consent": True,
                                                 "project_id": project_id}).json()["id"]
    r = client.post("/api/extension/tokens", json={"project_id": project_id, "label": "Chrome A",
                                                   "endpoint_id": ep})
    assert r.status_code == 201, r.text
    return r.json()["token"], r.json()["id"], ep


def _h(token):
    return {"authorization": f"Bearer {token}"}


def _session(client, token, origin="https://app.example.test"):
    r = client.post("/api/ext/v1/sessions", headers=_h(token),
                    json={"origin": origin, "browser": "Chromium", "browser_version": "140"})
    return r


def _events():
    stats = json.loads((FX / "getstats_direct_chrome.json").read_text())
    sdp = (FX / "offer_local.sdp").read_text()
    return [
        {"t": "2026-11-25T10:00:00Z", "kind": "nav.committed", "tab_url": PAGE,
         "data": {"url": PAGE, "transition": "typed"}},
        {"t": "2026-11-25T10:00:00Z", "kind": "http.response", "tab_url": PAGE, "data": {
            "url": PAGE, "method": "GET", "status": 200, "type": "main_frame",
            "headers": [["content-type", "text/html"],
                        ["set-cookie", "connect.sid=s%3Atopsecretcookie; Path=/"]]}},
        {"t": "2026-11-25T10:00:01Z", "kind": "ws.open", "tab_url": PAGE,
         "data": {"ws_id": "w1", "url": "ws://signal.example.test/socket?auth=abc"}},
        {"t": "2026-11-25T10:00:02Z", "kind": "rtc.created", "tab_url": PAGE, "data": {
            "pc_id": "pc1", "config": {"iceTransportPolicy": "all", "ice_servers": [
                {"urls": ["stun:stun.example.test:3478"], "has_credential": False},
                {"urls": "turn:turn.example.test:3478", "has_credential": True,
                 "credential": "should-not-be-kept"}]}}},
        {"t": "2026-11-25T10:00:03Z", "kind": "rtc.sdp", "tab_url": PAGE,
         "data": {"pc_id": "pc1", "side": "local", "type": "offer", "sdp": sdp}},
        {"t": "2026-11-25T10:00:04Z", "kind": "rtc.state", "tab_url": PAGE,
         "data": {"pc_id": "pc1", "which": "ice", "state": "connected"}},
        {"t": "2026-11-25T10:00:05Z", "kind": "rtc.stats", "tab_url": PAGE,
         "data": {"pc_id": "pc1", "stats": stats}},
        {"t": "2026-11-25T10:00:05Z", "kind": "page.resources", "tab_url": PAGE, "data": {
            "page_url": PAGE, "entries": [
                {"url": "http://cdn.other.test/lib.js", "initiator_type": "script"},
                {"url": "https://www.googletagmanager.com/gtm.js?id=1", "initiator_type": "script"}]}},
        {"t": "2026-11-25T10:00:06Z", "kind": "page.geolocation_request", "tab_url": PAGE, "data": {}},
        {"t": "2026-11-25T10:00:06Z", "kind": "page.storage", "tab_url": PAGE,
         "data": {"local_keys": ["authToken", "theme"], "session_keys": []}},
        {"t": "2026-11-25T10:00:07Z", "kind": "page.console_error", "tab_url": PAGE,
         "data": {"message": "failed with Bearer abcdefghijklmnop"}},
        # out of scope: different page
        {"t": "2026-11-25T10:00:08Z", "kind": "nav.committed", "tab_url": "https://evil.example/",
         "data": {"url": "https://evil.example/"}},
        {"t": "2026-11-25T10:00:08Z", "kind": "bogus.kind", "tab_url": PAGE, "data": {}},
    ]


def test_token_lifecycle_and_auth(client, project):
    authorize(client, project["id"])
    token, tid, _ = _pair(client, project["id"])
    assert token.startswith("sixext_")
    listed = client.get("/api/extension/tokens").json()
    assert "token" not in listed[0] and "token_hash" not in listed[0]
    assert client.get("/api/ext/v1/hello").status_code == 401
    assert client.get("/api/ext/v1/hello", headers=_h("sixext_wrong")).status_code == 401
    hello = client.get("/api/ext/v1/hello", headers=_h(token)).json()
    assert hello["project"]["name"] == "StrangerTalk"
    assert hello["scope"][0]["host_patterns"] == ["app.example.test"]
    client.post(f"/api/extension/tokens/{tid}/revoke")
    assert client.get("/api/ext/v1/hello", headers=_h(token)).status_code == 401


def test_session_requires_scope(client, project):
    authorize(client, project["id"])
    token, _, _ = _pair(client, project["id"])
    r = _session(client, token, "https://not-authorized.example")
    assert r.status_code == 403 and r.json()["code"] == "scope_violation"
    assert _session(client, token).status_code == 201


def test_batch_ingest_end_to_end(client, project):
    pid = project["id"]
    authorize(client, pid)
    token, _, ep = _pair(client, pid)
    sid = _session(client, token).json()["id"]
    r = client.post(f"/api/ext/v1/sessions/{sid}/batches", headers=_h(token),
                    json={"seq": 0, "events": _events()})
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["accepted"] == 11
    assert res["rejected_out_of_scope"] == 1 and res["rejected_invalid"] == 1
    assert res["evidence_id"] and res["new_findings"]

    # Retried upload of the same batch is idempotent.
    again = client.post(f"/api/ext/v1/sessions/{sid}/batches", headers=_h(token),
                        json={"seq": 0, "events": _events()}).json()
    assert again["duplicate"] is True

    # Evidence is encrypted and fully redacted.
    ev = client.get(f"/api/evidence/{res['evidence_id']}").json()
    assert ev["encrypted"] and ev["kind"] == "browser_capture" and ev["endpoint_id"] == ep
    body = client.get(f"/api/evidence/{res['evidence_id']}/content").content
    for secret in (b"supersecret", b"topsecretcookie", b"should-not-be-kept",
                   b"supersecretpasswordvalue", b"abcdefghijklmnop", b"auth=abc"):
        assert secret not in body, secret
    assert b"evil.example" not in body

    rules = {f["rule_id"]: f for f in client.get("/api/findings", params={"project_id": pid}).json()}
    for rid in ("SIX-HTTP-010", "SIX-COOK-002", "SIX-RTC-001", "SIX-RTC-012", "SIX-HTTP-040",
                "SIX-PRIV-010", "SIX-APP-001"):
        assert rid in rules, sorted(rules)
    assert rules["SIX-RTC-001"]["endpoint_id"] == ep
    assert rules["SIX-PRIV-010"]["status"] == "needs_verification" or \
        rules["SIX-PRIV-010"]["status"] == "potential"

    # The browser's PeerConnection appears as a WebRTC session with state history and ICE config.
    [ws] = [w for w in client.get("/api/webrtc/sessions").json() if w["source"] == "extension"]
    assert ws["summary"]["selected_pair"]["path"] == "direct"
    assert ws["summary"]["ice_config"]["policy"] == "all"
    assert ws["summary"]["state_history"][0]["state"] == "connected"
    detail = client.get(f"/api/webrtc/sessions/{ws['id']}").json()
    assert sum(p["selected"] for p in detail["pairs"]) == 1

    # A second stats snapshot with the same path replaces candidates, no duplicate observations.
    stats = json.loads((FX / "getstats_direct_chrome.json").read_text())
    r2 = client.post(f"/api/ext/v1/sessions/{sid}/batches", headers=_h(token), json={"seq": 1, "events": [
        {"t": "x", "kind": "rtc.stats", "tab_url": PAGE, "data": {"pc_id": "pc1", "stats": stats}}]}).json()
    assert r2["observations"] == 0
    detail2 = client.get(f"/api/webrtc/sessions/{ws['id']}").json()
    assert len(detail2["candidates"]) == len(detail["candidates"])

    # Live events carry the notable browser activity.
    kinds = {e["kind"] for e in client.get("/api/events", params={"kind": "browser."}).json()}
    assert {"browser.ws.open", "browser.rtc.state", "browser.batch"} <= kinds

    bs = client.get(f"/api/browser/sessions/{sid}").json()
    assert bs["counters"]["accepted"] == 12 and bs["counters"]["batches"] == 2
    end = client.post(f"/api/ext/v1/sessions/{sid}/end", headers=_h(token), json={"reason": "stopped"})
    assert end.json()["status"] == "ended"
    after = client.post(f"/api/ext/v1/sessions/{sid}/batches", headers=_h(token),
                        json={"seq": 2, "events": []})
    assert after.status_code == 422


def test_insecure_websocket_from_https_page(client, project):
    authorize(client, project["id"])
    token, _, _ = _pair(client, project["id"], endpoint=False)
    sid = _session(client, token).json()["id"]
    client.post(f"/api/ext/v1/sessions/{sid}/batches", headers=_h(token), json={"seq": 0, "events": [
        {"t": "x", "kind": "ws.open", "tab_url": PAGE, "data": {"url": "ws://app.example.test/ws"}}]})
    rules = {f["rule_id"] for f in client.get("/api/findings").json()}
    assert "SIX-HTTP-042" in rules


def test_other_tokens_session_is_invisible(client, project):
    authorize(client, project["id"])
    t1, _, _ = _pair(client, project["id"], endpoint=False)
    t2, _, _ = _pair(client, project["id"], endpoint=False)
    sid = _session(client, t1).json()["id"]
    r = client.post(f"/api/ext/v1/sessions/{sid}/batches", headers=_h(t2), json={"seq": 0, "events": []})
    assert r.status_code == 404


def test_batch_size_limit(client, project):
    authorize(client, project["id"])
    token, _, _ = _pair(client, project["id"], endpoint=False)
    sid = _session(client, token).json()["id"]
    big = [{"t": "x", "kind": "page.error", "tab_url": PAGE, "data": {"message": "m"}}] * 2001
    r = client.post(f"/api/ext/v1/sessions/{sid}/batches", headers=_h(token), json={"seq": 0, "events": big})
    assert r.status_code == 422
