# Stranger Inspector X — Architecture

Stranger Inspector X (SIX) is an independent, black-box assessment platform for
web applications the operator is authorized to test. It observes a target only
from the outside — as a browser, a network endpoint, or a WebRTC peer would —
and never requires code, agents or configuration on the target itself.

The first target is the operator's own StrangerTalk deployment, but nothing in
the code knows about StrangerTalk: targets are data.

## 1. Guiding rules

| Rule | Where it is enforced |
| --- | --- |
| Nothing touches a host that is not covered by an active scope authorization | `strangerx.core.scope.ScopeGuard` — every collector receives a guard and must call `guard.require(url)` before any I/O |
| Production testing is non-destructive | Collectors declare `intrusiveness`; the scheduler refuses anything above `passive`/`safe` unless the authorization's environment is `staging` and `allow_intrusive` is set |
| Observations are not findings, findings are not confirmed until verified | `Finding.status` lifecycle: `potential → needs_verification → confirmed / false_positive / accepted_risk`; only a verification record moves a finding to `confirmed` |
| Every finding links to evidence | `finding_evidence` association; the API refuses to create a finding without at least one evidence id |
| Evidence is immutable and hashed | `strangerx.evidence.EvidenceStore` — content-addressed by SHA-256, files written once with mode 0400, DB rows append-only |
| Every action is audited | `strangerx.core.audit` — hash-chained `audit_log` table, `GET /api/audit/verify` recomputes the chain |
| AI is optional and advisory | Phase 10: AI adapters only read evidence through the API and must cite evidence ids; there is no code path where AI output creates a confirmed finding |
| No fake data | The dashboard renders only API responses; empty states say "no data", never placeholder numbers |

## 2. Components

```
                         ┌───────────────────────────── Operator workstation ─────────────────────────────┐
                         │                                                                                │
  ┌──────────────┐  TLS  │  ┌─────────────────────┐   REST + WS   ┌──────────────────────────────────────┐ │
  │ Endpoint     │◀─────▶│  │  Controller API     │◀─────────────▶│ Web dashboard (React/Vite)           │ │
  │ agent (B)    │ WS    │  │  FastAPI, Python    │               │ Desktop shell (Tauri 2) wraps same UI│ │
  └──────────────┘       │  │                     │               └──────────────────────────────────────┘ │
                         │  │  ┌───────────────┐  │  localhost    ┌──────────────────────────────────────┐ │
  ┌──────────────┐       │  │  │ Scope guard   │  │◀─────────────▶│ Browser extension (MV3, allowlisted) │ │
  │ Endpoint     │◀─────▶│  │  │ Collectors    │  │  token-auth   └──────────────────────────────────────┘ │
  │ agent (A)    │       │  │  │ Analyzers     │  │                                                        │
  └──────────────┘       │  │  │ Finding engine│  │   SQLite (SQLAlchemy + Alembic)                        │
                         │  │  │ Event bus     │  │   Evidence store (content-addressed, SHA-256, AES-GCM) │
                         │  │  │ Evidence store│  │                                                        │
                         │  │  └───────────────┘  │                                                        │
                         │  └─────────────────────┘                                                        │
                         └────────────────────────────────────────────────────────────────────────────────┘
                                         │  in-scope requests only
                                         ▼
                                 Target (e.g. StrangerTalk): web app, signaling, STUN/TURN
```

### 2.1 Controller backend (`backend/`, Python 3.12, FastAPI)

| Package | Responsibility |
| --- | --- |
| `strangerx.core` | settings, structured errors, ids, hashing, scope guard, audit chain |
| `strangerx.db` | SQLAlchemy models, session factory, Alembic migrations |
| `strangerx.evidence` | immutable, hashed, optionally encrypted evidence store |
| `strangerx.events` | in-process event bus; normalized events are persisted and fanned out to WebSocket subscribers; findings travel on a separate high-priority channel |
| `strangerx.collectors` | code that performs I/O against a target (HTTP surface probe, TLS metadata). Each collector is scope-guarded and declares its intrusiveness |
| `strangerx.analyzers` | pure functions from collected metadata to `Observation`s: security headers, CSP, cookies, CORS, WebRTC SDP/candidates/getStats |
| `strangerx.findings` | rules that promote observations to findings with severity, confidence, evidence, impact, remediation and false-positive notes |
| `strangerx.capture` | packet capture (phase 5): Wireshark tool detection, interface listing and access checks, scope → BPF/display-filter planning, dumpcap process control with live counters, PCAP/PCAPNG validation, TShark field dissection, flow attribution and network analysis (DNS, TLS/SNI/ALPN, HTTP/1.1/2/3, QUIC, TCP quality, STUN/TURN/ICE, DTLS/RTP media paths) producing ordinary observations |
| `strangerx.modules` | assessment modules: orchestrate collector → analyzers → findings, emit events, return structured results |
| `strangerx.api` | FastAPI routers; OpenAPI is generated at `/openapi.json` and exported to `docs/openapi.json` |

Analyzers never do I/O. That keeps them deterministic, fixture-testable and
reusable from the extension import path, the agent upload path and offline
PCAP/HAR imports.

### 2.2 Web dashboard (`dashboard/`, React + TypeScript + Vite)

Talks only to the controller API. Live data arrives over `/api/events/ws`
(SSE fallback at `/api/events/stream`). Every metric is computed from API data;
loading, empty and error states are explicit.

### 2.3 Desktop application (`desktop/`, Tauri 2) — phase 3/5

Wraps the dashboard and adds native capabilities the browser cannot have:
starting the local controller, interface enumeration, TShark capture control,
PCAP drag-and-drop, tray status, native notifications. Tauri commands are an
allowlist of named operations — there is no generic shell command.

### 2.4 Endpoint agent (`agent/`, Python ≥ 3.11) — phase 4

One agent per test device, installed and started by the device owner (`six-agent`).

* **Gateway.** `strangerx serve` also runs the *agent gateway*: a separate ASGI app on its own
  port (default 127.0.0.1:8743; `--agent-host 0.0.0.0` for other devices), TLS-only with a
  self-signed certificate in `<data_dir>/secrets/agent-gateway.{crt,key}`. It serves only the
  agent WebSocket (`/agent/v1/ws`) and a health check, and rejects any request carrying an
  `Origin` header (browsers). The dashboard API stays loopback-only.
* **Pairing.** The operator creates an enrollment for a device (new or already registered):
  a 120-bit, single-use code valid for 10 minutes, stored as SHA-256, bundled with the gateway
  URL and the certificate's SHA-256 into an enrollment string (`SIX1-…`). On the device,
  `six-agent enroll` shows every operation and what it collects, requires the owner's typed
  consent, generates an Ed25519 key (never leaves the device), pins the certificate *before
  sending anything*, and proves key possession by signing the server nonce. Re-pairing a device
  retires its previous agent.
* **Authentication.** Every connection: server nonce → agent signs
  `six-agent-v1|auth|nonce|agent_id|cert_sha256`. Binding the certificate means a relayed
  signature from a TLS interceptor does not verify. Revoked/replaced agents are refused and a
  connected one is disconnected immediately. Failed attempts are rate-limited per address.
* **Operations** (`strangerx/agents/ops.py` ↔ `six_agent/ops/`): `system.info`,
  `net.interfaces`, `net.routes`, `net.dns`, `net.public_ip`, `net.nat`, `net.latency`,
  `net.stats`, and the opt-in `capture.packets` (off unless the device owner enables it with
  `six-agent config --enable capture.packets`: a ≤120 s / ≤20 MB dumpcap capture of traffic to
  in-scope hosts resolved on the device (limited to the ports their authorizations name), filter built on the device from parsed addresses, shown
  on the device while it runs; the file streams as ordered `chunk` messages before the result,
  whose size/SHA-256 the controller verifies before re-applying the scope and ingesting it as a
  capture). Nothing else exists. The controller validates parameters (DNS hosts and latency
  URLs must be in scope); the agent re-validates them and refuses operations its owner disabled.
  Third-party endpoints (IP-echo services, STUN servers) are contacted only if the owner approved
  them on the device. The only subprocesses are fixed, argument-less read-only tools
  (`route -n get default`, `scutil --dns`) on macOS.
* **Jobs.** Requested operations are queued (10-minute TTL), delivered when the agent is
  connected, re-delivered after a reconnect (all operations are read-only), and results are
  stored as encrypted evidence, analysed into observations/findings, and published as live
  `agent.*` events. The device diagnostics view separates device-local facts from what servers,
  peers, STUN/TURN and the network path can observe.
* **Transparency on the device.** Every request is printed on the agent's terminal and
  appended to `~/.six-agent/activity.log`; `six-agent status` and `six-agent run-op` show what
  is enabled and exactly what an operation returns.

### 2.5 Browser extension (`extension/`, MV3) — phase 7

Inactive by default; it has no host access to any site until the user starts a recording.

* **Pairing.** The operator creates a token under Devices → Browser extension (shown once,
  stored as SHA-256, revocable, optionally bound to a device). The extension sends it as a
  Bearer token to `/api/ext/v1/*` on a loopback controller only (non-loopback URLs are refused).
* **Start.** From the popup, on the current tab: the controller's scope list must cover the
  tab's host → the user grants host access for that one origin (`optional_host_permissions`) →
  the controller opens a browser session (refuses hosts outside scope) → two content scripts are
  registered for that origin only (`persistAcrossSessions: false`) → the tab reloads so the
  instrumentation is in place before the page creates connections.
* **Collection.** Service worker `webRequest` (filtered to the recorded tab): document response
  headers, responses that set cookies / carry CORS headers / fail, redirects, request errors.
  MAIN-world instrumentation: RTCPeerConnection lifecycle, ICE config summary (URLs and
  *whether* a credential exists), redacted SDP, getStats every 3 s, WebSocket URL/close
  code/message *counts*, CSP violations, page errors, getUserMedia / geolocation *requests*,
  resource URLs, and storage key *names*. An isolated-world relay batches events to the
  service worker; uploads are sequence-numbered and idempotent.
* **Visibility & control.** Toolbar badge (REC / II), an on-page indicator, elapsed time and
  captured/sent/queued/dropped counts in the popup, pause/resume (recorded as markers), stop.
  Retention: unsent events capped (default 5000, oldest dropped and counted); events not
  delivered at stop are kept locally with Retry / Discard.
* **Server side** (`strangerx.browser.ingest`): re-redacts everything, rejects events whose
  page or (for HTTP) URL is outside scope, stores each batch as encrypted evidence, runs the
  same analyzers as active modules (headers, cookies, SDP, getStats → WebRTC session with
  selected pair) plus page-only rules, and publishes `browser.*` live events.

## 3. Data model

All tables are created by Alembic migrations `0001_initial`, `0002_browser_capture` (extension tokens, browser-session ownership/status) `0003` (agent keys/metadata, enrollment ownership, `agent_jobs`) and `0004_captures` (capture provenance, status and analysis state, `capture_flows`, packet → flow link). Key entities:

| Entity | Notes |
| --- | --- |
| `projects` | top-level container |
| `targets` | base URL + kind (`web_app`, `signaling`, `stun`, `turn`, `api`) |
| `scope_authorizations` | host patterns, environment (`production`/`staging`/`lab`), allowed intrusiveness, validity window, who authorized and the authorization statement. Revocable, never deleted |
| `assessments` | a run of one or more modules against targets in a project; state machine `created → running → completed / failed / cancelled` |
| `assessment_tasks` | one module execution; status, error (structured), timings |
| `endpoints` / `agents` | test devices and their paired agents (phase 4) |
| `network_interfaces` | agent interface snapshots (phase 4) |
| `captures`, `capture_flows`, `packets` | phase 5: a capture (live, import or agent) points at its pcap evidence and records its request, scope enforcement and file info; flows are attributed (`in_scope`, `webrtc_session`, `webrtc_unattributed`); packet rows (capped) hold metadata only |
| `browser_sessions` | phase 7 |
| `webrtc_sessions`, `ice_candidates`, `candidate_pairs` | WebRTC intelligence; candidates record *who observed them* (`observed_by`) and *visibility* (`local`, `remote_peer`, `signaling_server`, `stun_turn`) |
| `events` | normalized timeline events (indexed by assessment, time, kind) |
| `observations` | analyzer output: category, key, value, observed-by, visibility, evidence |
| `findings` | full finding record (see §4) |
| `evidence` | content hash, size, media type, source, collector, encryption flag, captured-at |
| `verification_records` | who/what verified a finding, method, result, evidence |
| `reports` | generated report artifacts (phase 11) |
| `audit_log` | hash chain |

## 4. Finding lifecycle and confidence

```
 observation ──rule──▶ finding(potential) ──verification──▶ confirmed
                              │                       └────▶ false_positive
                              └──operator──▶ accepted_risk
```

* **Severity** (`info, low, medium, high, critical`) describes impact *if real*.
* **Confidence** (`low, medium, high`) describes how sure the evidence makes us.
* A rule may create a finding directly as `confirmed` only when the evidence
  *is* the vulnerability (e.g. a response header that is absent in the captured
  response is a directly observed fact). Even then the finding records the
  exact response it was observed on and its false-positive considerations
  (e.g. the header might be set by a CDN on other paths).

## 5. Event streaming

Collectors and modules publish normalized `Event`s (`kind`, `severity`,
`assessment_id`, `endpoint_id`, `summary`, `data`, `evidence_ids`). The bus
persists each event, then fans out to subscribers. Subscribers have bounded
queues; a slow dashboard drops telemetry (and is told how many were dropped)
but **finding** events are on a separate channel with a larger buffer and are
never dropped silently.

## 6. Replaceability

Each subsystem sits behind a documented interface:

* `Collector` protocol — `name`, `intrusiveness`, `collect(guard, target) -> CollectResult`
* `Analyzer` — plain function `(input) -> list[Observation]`
* `FindingRule` — `(observations) -> list[FindingDraft]`
* `EvidenceStore` — `put(bytes, media_type, source) -> EvidenceRef`, `open(id)`, `verify(id)`
* `EventBus` — `publish(event)`, `subscribe(channel)`
* `AIProvider` (phase 10) — `complete(messages, evidence_context) -> AIAnswer`

## 7. Phase plan

See [PHASES.md](PHASES.md) for acceptance criteria and current status of each phase.
