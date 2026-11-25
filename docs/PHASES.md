# Phase plan, acceptance criteria and status

Status legend: **done** = implemented, tested, verified end to end · **partial** = the listed
parts are done, the rest is explicitly open · **planned** = not started (no placeholder code
pretending otherwise).

| Phase | Scope | Status |
| --- | --- | --- |
| 1 | Architecture, threat model, repo structure, dev environment | done |
| 2 | Backend, database, migrations, API contracts | done |
| 3 | Web dashboard (done) · Tauri desktop shell (planned — Rust toolchain not installed) | partial |
| 4 | Endpoint agents, authenticated pairing | planned (device registry + consent done) |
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
* **Agents** (phase 4) do not exist; the overview reports 0 connected agents.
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
