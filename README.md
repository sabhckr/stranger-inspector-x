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
* **Browser extension** (Chromium MV3): records one tab on one in-scope origin you start it
  on — response headers, cookies (attributes only), WebSocket and WebRTC metadata with live
  `getStats()`, CSP violations, permission requests — with a badge, on-page indicator,
  pause and stop. Pair it under **Devices → Browser extension**.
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

**Browser extension:** `cd extension && npm install && npm run build`, then load `extension/dist`
via `chrome://extensions` → Developer mode → Load unpacked. Create a pairing token under
**Devices → Browser extension**, paste it in the extension's options, open the in-scope site and
press **Start recording** in the popup.

Scripted API calls must send `x-six-client: 1` on POST requests (CSRF protection).

## Test

```bash
cd backend && .venv/bin/pytest && .venv/bin/ruff check src tests     # 91 tests
cd dashboard && npm test && npm run build                             # 11 tests + typecheck/build
cd extension && npm test && npm run typecheck && npm run e2e          # 9 unit tests + 39 e2e checks in Chromium
```

## Principles

Findings are not confirmed until evidence or a verification record says so. Evidence is immutable
and hashed. Secrets (cookie values, tokens, ICE passwords) are redacted before anything is stored.
No simulated metrics anywhere. No stealth, persistence, credential theft, session hijacking,
remote shells or destructive testing.
