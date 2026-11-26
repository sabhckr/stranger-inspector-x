"""End-to-end: real controller (API + TLS agent gateway) and two real agent processes.

Both "devices" run on this machine with separate state directories, so this proves pairing,
authentication, dispatch, revocation and recovery — not different-ISP behaviour.
Nothing leaves the machine: the STUN servers and the latency target are local.

    agent/.venv/bin/python agent/e2e/run_e2e.py
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from six_agent.ops.stun import build_success

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
from tests.support import pcapgen  # noqa: E402  (synthetic, protocol-correct frames)

AGENT_BIN = ROOT / "agent" / ".venv" / "bin" / "six-agent"
CTRL_BIN = ROOT / "backend" / ".venv" / "bin" / "strangerx"
API_PORT, GW_PORT, TARGET_PORT, STUN_PORTS = 8767, 8744, 8823, (34780, 34781)
API = f"http://127.0.0.1:{API_PORT}"

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: object, detail: str = "") -> None:
    results.append((name, bool(ok), detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}{f' — {detail}' if detail else ''}", flush=True)


def call(method: str, path: str, body: dict | None = None) -> tuple[int, dict | list]:
    req = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"content-type": "application/json", "x-six-client": "1"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def ok(method: str, path: str, body: dict | None = None):
    code, data = call(method, path, body)
    if code >= 300:
        raise RuntimeError(f"{method} {path} → {code} {data}")
    return data


def wait(fn, timeout: float = 20.0, step: float = 0.2):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return None


# ------------------------------------------------------------------ local fixtures
def stun_server(port: int, stop: threading.Event) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            data, src = s.recvfrom(2048)
        except TimeoutError:
            continue
        if len(data) >= 20:
            s.sendto(build_success(data[8:20], src[0], src[1]), src)
    s.close()


class Target(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"lab")

    def log_message(self, *_a):
        pass


def start_controller(data_dir: Path, log: Path) -> subprocess.Popen:
    env = {**os.environ, "SIX_DATA_DIR": str(data_dir), "SIX_BIND_PORT": str(API_PORT)}
    p = subprocess.Popen([str(CTRL_BIN), "serve", "--agent-port", str(GW_PORT)], env=env,
                         stdout=log.open("ab"), stderr=subprocess.STDOUT)
    if not wait(lambda: call("GET", "/api/health")[0] == 200 if _up() else False, 30):
        p.kill()
        raise RuntimeError(f"controller did not start; see {log}")
    return p


def _up() -> bool:
    try:
        with socket.create_connection(("127.0.0.1", API_PORT), timeout=0.3):
            return True
    except OSError:
        return False


def agent(home: Path, *args: str, log: Path | None = None, wait_exit: bool = True,
          env_extra: dict[str, str] | None = None):
    env = {**os.environ, "SIX_AGENT_HOME": str(home), "PYTHONUNBUFFERED": "1", **(env_extra or {})}
    if wait_exit:
        return subprocess.run([str(AGENT_BIN), *args], env=env, capture_output=True, text=True, timeout=60)
    assert log is not None
    return subprocess.Popen([str(AGENT_BIN), *args], env=env, stdout=log.open("ab"), stderr=subprocess.STDOUT)


def jobs_done(agent_id: str, ids: list[str]):
    js = {j["id"]: j for j in ok("GET", f"/api/agents/{agent_id}/jobs?limit=100")}
    return js if all(js[i]["status"] in ("done", "failed", "expired", "cancelled") for i in ids) else None


def feed_pipe(fifo: Path) -> threading.Thread:
    """Write a small capture into the pipe the device owner designated as a capture source:
    an HTTP exchange with the in-scope lab target and a TLS connection to an unrelated site."""
    c = pcapgen.Capture()
    pcapgen._tcp_session(c, "127.0.0.1", 50100, "127.0.0.1", TARGET_PORT,
                         [b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"],
                         [b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nlab"])
    pcapgen._tcp_session(c, "192.168.1.20", 50101, pcapgen.OTHER_SITE, 443,
                         [pcapgen.tls_record(pcapgen.client_hello_body(pcapgen.SECRET_NAME, ["h2"]))],
                         [pcapgen.server_hello(0x0304)])
    data = c.pcap()

    def run() -> None:
        with fifo.open("wb") as fh:  # blocks until dumpcap opens the pipe
            fh.write(data)
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="six-agent-e2e-"))
    data_dir, logs = tmp / "controller", tmp / "logs"
    logs.mkdir()
    home_a, home_b, home_x = tmp / "device-a", tmp / "device-b", tmp / "device-x"
    stop = threading.Event()
    for port in STUN_PORTS:
        threading.Thread(target=stun_server, args=(port, stop), daemon=True).start()
    httpd = ThreadingHTTPServer(("127.0.0.1", TARGET_PORT), Target)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    ctrl = start_controller(data_dir, logs / "controller.log")
    procs: dict[str, subprocess.Popen] = {}
    crashed = True
    try:
        gw = ok("GET", "/api/agents/gateway")
        check("agent gateway running over TLS", gw["running"] and gw["urls"][0].startswith("wss://"), gw["urls"][0])
        project = ok("POST", "/api/projects", {"name": "Agents E2E", "description": ""})
        pid = project["id"]
        ok("POST", f"/api/projects/{pid}/authorizations", {
            "host_patterns": ["127.0.0.1"], "schemes": ["http"], "environment": "lab", "max_intrusiveness": "safe",
            "authorized_by": "e2e", "statement": "Local lab services started by this test."})
        ok("POST", f"/api/projects/{pid}/targets", {"name": "lab", "base_url": f"http://127.0.0.1:{TARGET_PORT}/"})
        dev_b = ok("POST", "/api/endpoints", {"label": "Device B", "consent": True, "project_id": pid})

        enr_a = ok("POST", "/api/agents/enrollments", {"project_id": pid, "label": "Device A"})
        enr_b = ok("POST", "/api/agents/enrollments", {"project_id": pid, "endpoint_id": dev_b["id"]})
        stun = [a for p in STUN_PORTS for a in ("--approve-stun", f"127.0.0.1:{p}")]

        r = agent(home_a, "enroll", enr_a["enrollment_string"])
        check("enroll refuses without explicit consent (non-interactive)", r.returncode == 2 and "consent" in r.stderr)
        r = agent(home_a, "enroll", enr_a["enrollment_string"], "--consent", *stun)
        check("Device A enrolled", r.returncode == 0 and "Paired as agt_" in r.stdout, r.stderr.strip()[-200:])
        r = agent(home_b, "enroll", enr_b["enrollment_string"], "--consent", "--disable", "net.latency", *stun)
        check("Device B enrolled (pre-registered device, latency disabled by owner)", r.returncode == 0, r.stderr.strip()[-200:])
        r = agent(home_x, "enroll", enr_a["enrollment_string"], "--consent")
        check("enrollment string is single-use", r.returncode == 3 and "code_used" in r.stderr, r.stderr.strip())

        # A tampered pin (e.g. a TLS-intercepting proxy) is detected before anything is sent.
        enr_x = ok("POST", "/api/agents/enrollments", {"project_id": pid, "label": "Device X"})
        blob = json.loads(base64.urlsafe_b64decode(enr_x["enrollment_string"][5:] + "=="))
        blob["f"] = "00" * 32
        forged = "SIX1-" + base64.urlsafe_b64encode(json.dumps(blob).encode()).decode().rstrip("=")
        r = agent(home_x, "enroll", forged, "--consent")
        check("certificate pin mismatch refused before sending the code", r.returncode == 4 and "SECURITY" in r.stderr)
        still = [e["id"] for e in ok("GET", f"/api/agents/enrollments?project_id={pid}")]
        check("the code was not consumed by the refused attempt", enr_x["id"] in still)

        for f in ("config.json", "device.key"):
            mode = (home_a / f).stat().st_mode & 0o777
            check(f"agent {f} is 0600", mode == 0o600, oct(mode))

        procs["a"] = agent(home_a, "run", log=logs / "agent-a.log", wait_exit=False)
        procs["b"] = agent(home_b, "run", log=logs / "agent-b.log", wait_exit=False)
        agents = wait(lambda: (a := ok("GET", f"/api/agents?project_id={pid}")) and
                      sum(x["connected"] for x in a) == 2 and a)
        check("both agents connected", agents, "")
        if not agents:
            return 1
        A = next(x for x in agents if x["endpoint_label"] == "Device A")
        B = next(x for x in agents if x["endpoint_label"] == "Device B")
        check("Device B agent attached to the pre-registered device", B["endpoint_id"] == dev_b["id"])
        check("owner-disabled operation not advertised", "net.latency" not in B["capabilities"] and "net.latency" in A["capabilities"])
        check("overview counts connected agents", ok("GET", "/api/overview")["connected_agents"] == 2)

        code, body = call("POST", f"/api/agents/{B['id']}/jobs", {"op": "net.latency", "params": {"url": f"http://127.0.0.1:{TARGET_PORT}/"}})
        check("controller refuses an op the owner disabled", code == 422, body.get("message", ""))
        code, _ = call("POST", f"/api/agents/{A['id']}/jobs", {"op": "net.dns", "params": {"hosts": ["example.com"]}})
        check("controller refuses DNS lookups of out-of-scope hosts", code == 403)
        code, _ = call("POST", f"/api/agents/{A['id']}/jobs", {"op": "shell.exec", "params": {"cmd": "id"}})
        check("no such thing as a shell operation", code == 422)

        def run_all(ag: dict) -> dict[str, dict]:
            ids = {}
            for op in ag["capabilities"]:
                params = {"hosts": ["127.0.0.1"]} if op == "net.dns" else \
                    {"url": f"http://127.0.0.1:{TARGET_PORT}/", "samples": 5} if op == "net.latency" else {}
                ids[op] = ok("POST", f"/api/agents/{ag['id']}/jobs", {"op": op, "params": params})["id"]
            done = wait(lambda: jobs_done(ag["id"], list(ids.values())), 60)
            return {op: (done or {}).get(i, {}) for op, i in ids.items()}

        ra, rb = run_all(A), run_all(B)
        for label, res in (("A", ra), ("B", rb)):
            bad = {op: j.get("status") for op, j in res.items() if j.get("status") != "done"}
            check(f"Device {label}: every enabled operation completed", not bad,
                  json.dumps({op: res[op].get("error") for op in bad}) if bad else f"{len(res)} ops")
        nat = (ra.get("net.nat") or {}).get("result") or {}
        check("NAT check used only the approved STUN servers", [s["server"] for s in nat.get("stun", [])] == [f"127.0.0.1:{p}" for p in STUN_PORTS])
        check("NAT verdict derived from real STUN answers", nat.get("verdict", {}).get("mapping") == "endpoint_independent", json.dumps(nat.get("verdict")))
        lat = (ra.get("net.latency") or {}).get("result") or {}
        check("latency measured against the in-scope target", lat.get("ok") == 5 and lat.get("failed") == 0, f"avg {lat.get('avg_ms')} ms")
        pub = (ra.get("net.public_ip") or {}).get("result") or {}
        check("public IP: controller observation only (no echo service approved)",
              [o["source"] for o in pub.get("observations", [])] == ["controller"])
        ifs = (ra.get("net.interfaces") or {}).get("result") or {}
        check("interfaces reported with MACs reduced to vendor prefix",
              ifs.get("interfaces") and all(i["mac_oui"] is None or i["mac_oui"].endswith(":xx:xx:xx") for i in ifs["interfaces"]))

        view = ok("GET", f"/api/endpoints/{A['endpoint_id']}/diagnostics")
        local = {a["address"] for a in view["device_local"]["addresses"]["data"]}
        observable = json.dumps(view["observable_by_others"])
        private = [a for a in local if a.startswith(("10.", "192.168.", "172.", "fe80"))]
        check("diagnostics split: private addresses only in the device-local section",
              view["device_local"]["addresses"]["data"] and not any(p in observable for p in private), f"{len(local)} local addresses")
        ev = ok("GET", f"/api/evidence/{ra['net.interfaces']['evidence_id']}")
        check("agent results stored as encrypted evidence", ev["kind"] == "agent_result" and ev["encrypted"])
        log_a = [json.loads(x) for x in (home_a / "activity.log").read_text().splitlines()]
        check("every operation is in the device's local activity log", {x["op"] for x in log_a} >= set(A["capabilities"]), f"{len(log_a)} entries")
        check("operations printed on the device's terminal", "controller requested net.interfaces" in (logs / "agent-a.log").read_text())

        # Revocation: the running agent is disconnected and exits; it can never come back.
        ok("POST", f"/api/agents/{B['id']}/revoke")
        try:
            rc = procs["b"].wait(timeout=10)
        except subprocess.TimeoutExpired:
            rc = None
        check("revoked agent disconnected and exited (code 3)", rc == 3, f"exit {rc}")
        r = agent(home_b, "run", log=logs / "agent-b2.log", wait_exit=False)
        try:
            rc2 = r.wait(timeout=10)
        except subprocess.TimeoutExpired:
            r.kill()
            rc2 = None
        check("revoked agent cannot reconnect", rc2 == 3, f"exit {rc2}")

        # Offline queue: a job requested while the agent is down runs when it returns.
        procs["a"].send_signal(signal.SIGINT)
        procs["a"].wait(timeout=10)
        wait(lambda: not ok("GET", f"/api/agents/{A['id']}")["connected"], 10)
        queued = ok("POST", f"/api/agents/{A['id']}/jobs", {"op": "system.info", "params": {}})
        check("job queued while the agent is offline", queued["status"] == "queued")
        # Packet capture is opt-in: refused until the device owner enables it locally.
        cap_params = {"hosts": ["127.0.0.1"], "duration_s": 10, "max_kb": 512}
        code, body = call("POST", f"/api/agents/{A['id']}/jobs", {"op": "capture.packets", "params": cap_params})
        check("capture refused while the device has not enabled it", code == 422, body.get("message", ""))
        r = agent(home_a, "config", "--enable", "capture.packets")
        check("device owner enables packet capture locally", r.returncode == 0, r.stderr.strip()[-200:])
        fifo = tmp / "lab-capture-pipe"
        os.mkfifo(fifo)
        procs["a"] = agent(home_a, "run", log=logs / "agent-a.log", wait_exit=False,
                           env_extra={"SIX_AGENT_EXTRA_CAPTURE_SOURCE": str(fifo)})
        check("queued job delivered and completed after reconnect", wait(lambda: jobs_done(A["id"], [queued["id"]]), 20))
        caps_now = wait(lambda: "capture.packets" in (x := ok("GET", f"/api/agents/{A['id']}"))["capabilities"] and x, 10)
        check("agent now advertises capture.packets", caps_now)

        code, _ = call("POST", f"/api/agents/{A['id']}/jobs",
                       {"op": "capture.packets", "params": {**cap_params, "hosts": ["example.com"]}})
        check("controller refuses captures of out-of-scope hosts", code == 403)
        feeder = feed_pipe(fifo)
        cj = ok("POST", f"/api/agents/{A['id']}/jobs",
                {"op": "capture.packets", "params": {**cap_params, "interface": str(fifo)}})
        cres = (wait(lambda: jobs_done(A["id"], [cj["id"]]), 60) or {}).get(cj["id"], {})
        check("device capture recorded, uploaded and accepted", cres.get("status") == "done",
              json.dumps(cres.get("error")))
        cid = (cres.get("result") or {}).get("capture_id")
        capr = wait(lambda: (c := ok("GET", f"/api/captures/{cid}"))["analysis_status"] in ("done", "failed") and c, 60) \
            if cid else None
        capr = capr or {}
        enf = (capr.get("request") or {}).get("scope_enforcement") or {}
        dev_file = (capr.get("request") or {}).get("device_file") or {}
        check("capture stored as source=agent; device file SHA-256 verified and recorded",
              capr.get("source") == "agent" and dev_file.get("integrity") == "verified"
              and dev_file.get("sha256") == ((cres.get("result") or {}).get("file") or {}).get("sha256"))
        check("controller re-applied the scope: out-of-scope packets removed",
              enf.get("applied") and enf.get("packets_removed", 0) > 0 and enf.get("packets_kept", 0) > 0, json.dumps(enf))
        flows = ok("GET", f"/api/captures/{cid}/flows") if cid else []
        check("device capture analysed: only in-scope flows kept",
              capr.get("analysis_status") == "done" and flows and all(f["server"] == "127.0.0.1" for f in flows),
              f"{len(flows)} flows")
        check("out-of-scope name never stored", pcapgen.SECRET_NAME not in json.dumps([capr, flows]))
        check("capture indicator shown on the device", "CAPTURING packets" in (logs / "agent-a.log").read_text())
        feeder.join(timeout=1)

        # The real default interface: works with capture permission, otherwise explained.
        rj = ok("POST", f"/api/agents/{A['id']}/jobs", {"op": "capture.packets", "params": {**cap_params, "duration_s": 2}})
        rres = (wait(lambda: jobs_done(A["id"], [rj["id"]]), 60) or {}).get(rj["id"], {})
        err = rres.get("error") or {}
        check("real-interface capture completes or reports missing permission with a fix",
              rres.get("status") == "done" or (err.get("code") == "capture_permission_denied" and "ChmodBPF" in err.get("message", "")),
              rres.get("status") + (f" ({err.get('code')})" if err else ""))

        # Recovery: the controller restarts; the agent reconnects on its own (same pinned cert).
        ctrl.terminate()
        ctrl.wait(timeout=15)
        time.sleep(2)
        ctrl = start_controller(data_dir, logs / "controller.log")
        back = wait(lambda: ok("GET", f"/api/agents/{A['id']}")["connected"], 70, 0.5)
        check("agent reconnects automatically after a controller restart", back)
        if back:
            j = ok("POST", f"/api/agents/{A['id']}/jobs", {"op": "net.stats", "params": {}})
            check("operations work after recovery", (wait(lambda: jobs_done(A["id"], [j["id"]]), 20) or {}).get(j["id"], {}).get("status") == "done")
        check("audit chain intact", ok("GET", "/api/audit/verify")["ok"] is True)
        actions = {e["action"] for e in ok("GET", "/api/audit?limit=500")}
        check("pairing, jobs and revocation audited",
              {"agent.enrollment_created", "agent.enrolled", "agent.job_requested", "agent.revoked"} <= actions)
        crashed = False
    finally:
        for p in procs.values():
            if p.poll() is None:
                p.send_signal(signal.SIGINT)
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
        ctrl.terminate()
        stop.set()
        httpd.shutdown()
        failed = [r for r in results if not r[1]]
        if failed or crashed:
            print(f"logs kept in {logs}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
