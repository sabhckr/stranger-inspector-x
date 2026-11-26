# Stranger Inspector X

Independent black-box security, privacy and WebRTC assessment platform for web applications
you are authorized to test. First target: your own StrangerTalk deployment — but nothing in the
code is specific to it, and nothing is installed on the target.

* [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) ·
  [Phases, acceptance criteria & limitations](docs/PHASES.md) · [OpenAPI](docs/openapi.json)

## What works today

* **Controller API** (FastAPI, SQLite via SQLAlchemy + Alembic): projects, targets, scope
  authorizations, assessments, findings with a verification lifecycle, observations, immutable
  SHA-256 evidence (sensitive items AES-GCM encrypted), hash-chained audit log, live
  WebSocket/SSE event stream, health & diagnostics.
* **Scope enforcement**: every request — including each redirect hop — must be covered by an
  active authorization for host, scheme, port and intrusiveness level. Intrusive testing is
  impossible on production.
* **HTTP surface module** (safe): security headers, CSP, clickjacking, cookies (attributes only),
  HTTPS upgrade, TLS certificate, mixed content, third-party origins, public source maps.
* **CORS probe** (active): one GET with a foreign Origin.
* **WebRTC analyzer**: import `getStats()` JSON, `chrome://webrtc-internals` dumps or SDP;
  determines the selected candidate pair (never assumes a gathered candidate carries media),
  classifies addresses (public/private/CGNAT/mDNS/EUI-64), and states who can see each candidate
  (this device, remote participant, signaling server, STUN/TURN, network path).
* **Endpoint agents** (`six-agent`): one per test device, paired with a single-use code and the
  device owner's consent, authenticated by a device key over TLS with a pinned certificate.
  They run only eight documented, read-only diagnostics (interfaces, gateway, DNS, public IP,
  NAT, latency, counters, system info) plus an opt-in, scope-limited packet capture the device
  owner must enable, and show every request on the device. Results separate
  what stays on the device from what servers and peers can see.
* **Browser extension** (Chromium MV3): records one tab on one in-scope origin you start it
  on — response headers, cookies (attributes only), WebSocket and WebRTC metadata with live
  `getStats()`, CSP violations, permission requests — with a badge, on-page indicator,
  pause and stop. Pair it under **Devices → Browser extension**.
* **Packet capture & network analysis** (Wireshark's `dumpcap`/`tshark`): live captures limited
  to in-scope hosts and their authorized ports (interface access check with the exact permission fix, live counters,
  start/stop), drag-and-drop PCAP/PCAPNG import, and device captures from agents. Every file is
  re-checked against the scope, stored as encrypted SHA-256 evidence and analysed for DNS,
  TLS/SNI/ALPN, HTTP/1.1/2/3 and QUIC, TCP quality, STUN/TURN/ICE and WebRTC media paths —
  metadata only; encrypted payloads are never presented as readable. Install with
  `brew install wireshark` (macOS live capture also needs `brew install --cask wireshark-chmodbpf`).
* **Dashboard** (React + Vite): overview, projects & scope, assessments, devices, live monitor
  (virtualized), WebRTC analyzer with topology, privacy & app-security observations, findings with
  investigation drawer, evidence with hash verification, notifications, diagnostics.

## Run it

Requires Python 3.12+ and Node 20+.

```bash
cd backend
python3.12 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/strangerx serve          # http://127.0.0.1:8765, data in ./six-data (SIX_DATA_DIR to change)
```

```bash
cd dashboard
npm install
npm run dev                        # http://localhost:5173 (proxies /api to the controller)
```

Then: **Projects** → create a project → add a scope authorization (host patterns, environment,
max intrusiveness, your authorization statement) → add a target → **Assessments** → run
`http_surface`. For WebRTC, open a call on each device, export stats
(`copy(JSON.stringify([...(await pc.getStats()).values()]))` or the webrtc-internals “Create dump”),
register the device under **Devices**, and import under **WebRTC Analyzer**.

**Endpoint agent** (on each test device):

```bash
cd agent && python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/six-agent enroll 'SIX1-…'   # from Devices → Pair an endpoint agent; shows what it will do, asks consent
.venv/bin/six-agent run               # foreground; prints every request; Ctrl-C stops
```

For devices other than the controller's own machine, start the controller with
`strangerx serve --agent-host 0.0.0.0` (only the TLS agent channel is exposed). The device owner
can approve third-party endpoints at enrollment (`--approve-ip-echo https://…`,
`--approve-stun host:port`) — none are contacted otherwise.

**Browser extension:** `cd extension && npm install && npm run build`, then load `extension/dist`
via `chrome://extensions` → Developer mode → Load unpacked. Create a pairing token under
**Devices → Browser extension**, paste it in the extension's options, open the in-scope site and
press **Start recording** in the popup.

Scripted API calls must send `x-six-client: 1` on POST requests (CSRF protection).

## Test

```bash
cd backend && .venv/bin/pytest && .venv/bin/ruff check src tests     # 111 tests (capture tests need tshark/dumpcap)
cd dashboard && npm test && npm run build                             # 13 tests + typecheck/build
cd extension && npm test && npm run typecheck && npm run e2e          # 9 unit tests + 39 e2e checks in Chromium
cd agent && .venv/bin/pytest && .venv/bin/python e2e/run_e2e.py       # 15 unit tests + 46 e2e checks (real processes)
```

## Principles

Findings are not confirmed until evidence or a verification record says so. Evidence is immutable
and hashed. Secrets (cookie values, tokens, ICE passwords) are redacted before anything is stored.
No simulated metrics anywhere. No stealth, persistence, credential theft, session hijacking,
remote shells or destructive testing.
