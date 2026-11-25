# Phase plan, acceptance criteria and status

Status legend: **done** = implemented, tested, verified end to end · **partial** = the listed
parts are done, the rest is explicitly open · **planned** = not started (no placeholder code
pretending otherwise).

| Phase | Scope | Status |
| --- | --- | --- |
| 1 | Architecture, threat model, repo structure, dev environment | done |
| 2 | Backend, database, migrations, API contracts | done |
| 3 | Web dashboard (done) · Tauri desktop shell (planned — Rust toolchain not installed) | partial |
| 4 | Endpoint agents, authenticated pairing | done (macOS + Linux; Windows routes/DNS planned) |
| 5 | Network discovery, packet capture, PCAP import | planned (TShark not installed) |
| 6 | WebRTC intelligence | partial — import & analysis done; live in-browser capture via the extension done; Playwright-driven two-device call capture planned |
| 7 | Browser extension (MV3) | done (Chromium; Firefox build planned) |
| 8 | Application security modules | partial — HTTP surface + CORS probe done; auth/session/authz/API modules planned |
| 9 | Privacy analysis, cross-device correlation | partial — visibility model + privacy observations done; correlation planned |
| 10 | AI investigation engine | planned |
| 11 | Evidence management (done) · reporting (planned) | partial |
| 12 | Hardening, packaging, docs | planned |

## Phase 1 — acceptance criteria (met)

* `docs/ARCHITECTURE.md` describes every component, its interface and replaceability.
* `docs/THREAT_MODEL.md` lists assets, actors, threats and the control + status for each.
* Repository layout: `backend/`, `dashboard/`, `docs/` (later: `desktop/`, `agent/`, `extension/`).

## Phase 2 — acceptance criteria (met)

| Criterion | Verified by |
| --- | --- |
| All entities from the spec exist in one Alembic migration; up → down → up works | `tests/integration/test_integrity.py::test_migrations_up_down_up` |
| Evidence is SHA-256 content-addressed, read-only on disk, append-only in the DB (ORM + triggers), tamper is detected, sensitive evidence AES-GCM encrypted | `test_integrity.py` (5 tests) |
| Audit log is a hash chain; tampering is detected at the exact entry; secrets are redacted before hashing | `test_audit_chain_detects_tampering` |
| No request leaves the controller unless an active, unexpired, unrevoked authorization covers host, scheme, port and intrusiveness; redirects are checked per hop | `tests/unit/test_scope.py`, `test_live_http.py` (real sockets), `test_preflight_denies_out_of_scope_target`, `test_out_of_scope_redirect_recorded_not_followed` |
| Intrusive testing can never be authorized for production | `test_intrusive_production_authorization_rejected`, `test_intrusive_never_allowed_on_production_even_if_rule_says_so` |
| Cookie values / credentials never reach evidence, events or audit | `test_live_fetch_redacts_cookie`, `test_http_surface_end_to_end`, `test_sdp_import_stores_redacted` |
| Every finding has evidence, reproduction, impact, remediation, FP notes; non-direct findings are never auto-confirmed; re-runs re-observe instead of duplicating | `test_http_surface_end_to_end` |
| Module failures are recorded as structured errors with hints | `ScopeViolation/IntrusivenessDenied` responses; task `error` objects |
| Localhost API is protected against CSRF, DNS rebinding and cross-origin WebSocket reads | `test_csrf_header_required`, `test_untrusted_host_header_rejected`, `test_websocket_rejects_foreign_origin_and_streams_events` |
| OpenAPI document exported | `docs/openapi.json` (`strangerx openapi`) |

## Phase 3 (dashboard) — acceptance criteria (met)

* Every page reads real API data; empty states say so; there are no hardcoded metrics.
* Live WebSocket stream, batched per animation frame, auto-reconnect with backfill; pausing buffers events.
* Notifications never call an unverified finding "confirmed"; confirmed high/critical notices persist until acknowledged (`src/lib/live.test.ts`).
* WebRTC topology draws media edges only from the selected pair; inferred relationships are dashed (`src/pages/WebRTC.test.ts`).
* Every async view has loading, error (with hint), empty and content states (`src/components/ui.test.tsx`).
* `npm run build` and `tsc` pass. Verified visually in a browser against a live controller and a local lab target.

## Phase 4 (endpoint agents) — acceptance criteria (met)

| Criterion | Verified by |
| --- | --- |
| Pairing needs a single-use, 10-minute, hashed enrollment code plus the device owner's typed/explicit consent; codes can be cancelled; failures are rate-limited | `backend/tests/integration/test_agents.py` (`test_enrollment_and_reconnect`, `test_enrollment_rejections`); agent e2e |
| The agent pins the controller certificate and refuses a mismatch before sending the code | `agent/tests/test_protocol.py::test_certificate_pinning_over_real_tls`; e2e `certificate pin mismatch refused…`, `the code was not consumed…` |
| Every connection is authenticated by an Ed25519 signature bound to the certificate; a signature for another certificate or key fails | `test_enrollment_rejections` |
| Each device has its own agent; re-pairing retires the old one; revocation disconnects at once and blocks reconnection | `test_revoke_disconnects_and_blocks`, `test_repairing_a_device_replaces_the_old_agent`; e2e revocation checks (exit code 3) |
| Only the documented operations exist; unknown ops, owner-disabled ops and out-of-scope targets are refused by the controller and the agent | `test_job_validation`; `agent/tests/test_ops.py::test_operation_policy`; e2e |
| No third party is contacted unless the owner approved it | `test_local_ops_return_documented_shapes` (no echo without approval); e2e NAT/public-IP checks |
| Results are stored as encrypted evidence, analysed (e.g. SIX-PRIV-020 for MAC-derived IPv6), and device-local data is kept apart from what others can observe | `test_jobs_results_findings_and_separation`; e2e `diagnostics split…` |
| Disconnects and controller restarts recover automatically; jobs requested while offline run on reconnect; expired jobs are marked, not dropped | `test_offline_queue_expiry_and_foreign_results`; e2e recovery checks |
| A result for another agent's job is ignored | `test_offline_queue_expiry_and_foreign_results` |
| Every operation is visible on the device (terminal + activity.log, 0600 state files) | e2e activity-log and permission checks; `test_state_files_are_private` |

Run: `cd agent && .venv/bin/pytest && .venv/bin/python e2e/run_e2e.py` (35 checks: a real
controller with the TLS gateway, two real agent processes, local STUN servers and a local target).

## Phase 7 (browser extension) — acceptance criteria (met)

| Criterion | Verified by |
| --- | --- |
| Pairing tokens: shown once, hashed at rest, revocable; revocation ends active sessions; sessions are private to the token that opened them | `tests/integration/test_extension_api.py` |
| A recording cannot start for a host outside the project's active scope (checked in the extension and again by the controller) | e2e `start refused for out-of-scope host`; `test_extension_api.py::test_session_requires_scope` |
| Nothing is collected before start, from other tabs, or from other hosts; the controller rejects out-of-scope events | e2e `page not instrumented before start`, `every stored event came from the recorded in-scope tab`, `out-of-scope request (localhost) rejected` |
| Visible indicator, pause, stop, scope display, retention setting | e2e badge / on-page indicator / pause checks; popup screenshots in `extension/e2e/artifacts/` (not committed) |
| Cookie values, storage values, TURN credentials, WebSocket message content, secret query parameters and ICE passwords never reach the controller's evidence | e2e `secret never stored: *`, `SDP ice-pwd redacted`; `src/shared/shared.test.ts`; backend `test_redaction.py` |
| Live getStats produces a WebRTC session whose selected pair comes from transport stats | e2e `selected candidate pair identified from transport stats` |
| Browser observations become findings through the normal engine (never auto-confirmed unless the rule is direct) | e2e findings check; `test_extension_api.py::test_batch_ingest_end_to_end` |
| Uploads are idempotent; batch size is bounded | `test_extension_api.py` |

Run: `cd extension && npm test && npm run typecheck && npm run e2e` (the e2e uses Playwright's
Chrome for Testing build, a throwaway controller on :8766 and a lab page on :8822).

## Known limitations (current)

* **Desktop (Tauri 2)** is not scaffolded: `cargo`/`rustc` are not installed. Install with
  rustup, then phase 3b wraps the existing dashboard.
* **Packet capture / PCAP** needs TShark (Wireshark). `/api/diagnostics` reports it as missing; nothing is faked.
* **Agents — two-device testing** runs both agents on one machine. It proves pairing,
  authentication, isolation and recovery, not behaviour across different ISPs/NATs; run the agent
  on a second real device (`--agent-host 0.0.0.0` on the controller) for that.
* **Agents — platforms.** Default-route and resolver discovery are implemented for macOS and
  Linux; on Windows those two operations report `unsupported_platform` (honest failure).
* **Agents — key storage.** The device key and config are 0600 files in a 0700 directory, not in
  the OS keychain (phase 12). The agent runs in the foreground; no service installer yet.
* **Agents — measurements.** Latency/loss come from TCP connect timing (no ICMP, so no root).
  NAT checks classify mapping behaviour only (two approved STUN servers); filtering behaviour
  (RFC 5780) is not tested. IP-echo response parsing is best-effort across common formats.
* **Agent gateway certificate** is self-signed and valid for ~27 months; rotation means
  re-pairing agents (no rotation workflow yet).
* **Captures** are not an agent operation yet (phase 5, needs TShark).
* **WebRTC capture** is import-based (getStats JSON, chrome://webrtc-internals dump, SDP). The
  webrtc-internals parser was built against a synthetic fixture modelled on the dump format;
  validate against a real dump from your Chrome version.
* WebRTC visibility of *local* candidates (were they signaled?) cannot be proven from one
  device's export; it is labeled as likely and is resolved by cross-device correlation (phase 9).
* Mixed-content checks in `http_surface` scan the initial HTML only; the extension detects
  runtime mixed content when a recording is running. Source-map checks remain HTML-only.
* **Extension trust boundary.** The MAIN-world instrumentation shares the page's JavaScript
  realm, so the page can see it, bypass it or forge its events. Its observations are labelled
  `page_instrumentation`; webRequest-derived headers cannot be forged by the page.
* The extension only sees HTTP requests to hosts it has access to (the recorded origin, plus
  loopback). Third-party requests appear only as resource URLs from the page, not with headers.
* The pairing token is stored in `chrome.storage.local`, which Chrome also exposes to the
  extension's own content scripts (not to web pages). OS keychain storage is phase 12.
* If the browser restarts mid-recording, the content scripts are gone (non-persistent) but the
  controller session stays "active" until revoked or a new recording starts.
* MV3 service workers can be suspended when idle; the queue is mirrored to
  `chrome.storage.session` and is flushed on the next wake-up.
* The e2e covers Chromium only; Firefox (MV3 with different `webRequest` and `world` support)
  is not built yet.
* `http_surface` does not detect DNS rebinding between scope check and connect (host-name
  scope, not IP pinning). Planned: resolve-and-pin in the collector.
* The CSRF header defence assumes the controller only binds to loopback (enforced by `strangerx serve`).
* The evidence key lives in `<data_dir>/secrets/evidence.key` (0600); OS keychain storage is phase 12.
