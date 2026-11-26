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
| 5 | Network discovery, packet capture, PCAP import | done (live capture verified on real macOS interfaces with ChmodBPF) |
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

Run: `cd agent && .venv/bin/pytest && .venv/bin/python e2e/run_e2e.py` (46 checks: a real
controller with the TLS gateway, two real agent processes, local STUN servers and a local target;
includes the phase 5 device-capture checks).

## Phase 5 (network discovery, packet capture) — acceptance criteria (met)

Tools: Wireshark 4.6 command-line tools (`tshark`, `dumpcap`, `capinfos`). Test input is the
synthetic, protocol-correct scenario in `backend/tests/support/pcapgen.py` (documentation address
ranges): DNS, TLS 1.3/1.0, QUIC v1 Initial, plaintext HTTP, STUN binding, TURN allocation with a
REST-style username, ICE check, DTLS and RTP — plus out-of-scope DNS/TLS that must never be stored.

| Criterion | Verified by |
| --- | --- |
| Interfaces are discovered; access is checked before a capture starts and a missing permission is explained with the OS-specific fix, never faked | `test_live_capture_permission_denied_is_explained`, `test_real_interface_access_check_reports_permissions` (real `/dev/bpf*`); dashboard access check |
| A live capture can only start for addresses resolved from in-scope hosts (plus opt-in DNS / STUN cookie / recorded WebRTC candidates); the BPF filter is built only from parsed IP addresses; limits on duration, size and packets | `test_scope_filter_is_built_only_from_validated_addresses`, `test_live_capture_enforces_scope_filter_and_stops` (out-of-scope plan → 403, unknown interface → 422) |
| Before a file becomes evidence the controller re-applies the scope with TShark (sources such as pipes ignore capture filters) and records what it removed | `test_live_capture_enforces_scope_filter_and_stops` (`packets_removed > 0`); agent e2e `controller re-applied the scope` |
| Start/stop with live counters (real dumpcap progress, aggregated once per second, not per packet) | `test_live_capture_enforces_scope_filter_and_stops`; `dashboard/src/lib/live.test.ts` (pulses kept off the timeline) |
| PCAP/PCAPNG import (drag and drop) is validated before storing; invalid and compressed files are rejected with a reason; incomplete captures keep their complete records and are flagged | `test_import_rejects_invalid_and_keeps_incomplete`, `test_pcapfile_formats_and_errors` |
| Captures are immutable, encrypted, SHA-256-addressed evidence; no plaintext working file is left behind | `test_import_analysis_attribution_privacy_and_findings`, live and agent tests (`no plaintext left`) |
| Analysis: DNS (resolver, consistency, plaintext), TLS version/SNI/ALPN, HTTP/1.1, HTTP/2 (ALPN), HTTP/3/QUIC, TCP handshake/retransmissions/RTT, UDP, STUN reflexive address, TURN allocation, ICE checks, DTLS/RTP media path, per-flow loss/jitter | `test_import_analysis_attribution_privacy_and_findings` |
| Only flows attributable to the scope or a recorded WebRTC session are stored; out-of-scope names, URLs and the TURN username value are never stored; encrypted payloads are labelled as such, never shown as content | same test (`_all_text` sweep of every table and non-pcap evidence) |
| Packet observations correlate with browser-level data: candidate addresses from a recorded WebRTC session attribute flows; a selected pair is never assumed from a candidate | same test (`webrtc_session` attribution, SIX-RTC-005 stays `needs_verification`) |
| Findings go through the normal engine with honest status: SIX-TLS-003, SIX-NET-001 confirmed; SIX-PRIV-031 potential; SIX-RTC-005 needs verification; re-analysis is idempotent | same test |
| No TShark → analysis reported `unavailable`, capture endpoints answer 503 with a reason | `test_capture_tools_missing_is_reported_not_faked` |
| Interrupted captures (controller crash) are recovered on restart and the partial file is ingested | `test_recovery_ingests_interrupted_capture` |
| A host authorized only for some ports is captured only on those ports (BPF filter, post-capture check and agent filter); any-port authorizations on loopback/private addresses are flagged in the preview, because other local services share them | `test_capture_scope_respects_authorized_ports`; `agent/tests/test_ops.py::test_capture_is_opt_in_and_validated`; manual run below |
| Live capture on a real interface, start/stop from the dashboard | Manual run on macOS 27 with ChmodBPF (2026-11-26): `lo0`, scope `127.0.0.1` ports 8811 — 64 packets, all on 8811; a local Redis and the controller's own API on the same address were not recorded; the controller re-check removed 0 (the kernel filter already held). Device capture through the agent on `lo0`: 70 packets, upload SHA-256 verified, 0 removed. Agent e2e also captures on the real default interface |
| Device capture (`capture.packets`) is opt-in on the device, limited to in-scope hosts resolved on the device (≤120 s, ≤20 MB), visible on the device, streamed in ordered chunks whose size and SHA-256 are verified; tampered, oversized, out-of-order and unsolicited uploads are rejected; partial uploads are deleted on disconnect | `backend/tests/integration/test_agent_capture.py`; `agent/tests/test_ops.py::test_capture_is_opt_in_and_validated`; agent e2e (real dumpcap reading a named pipe, then the real default interface) |

Run: `cd backend && .venv/bin/pytest tests/integration/test_captures.py tests/integration/test_agent_capture.py`.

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
* **Live capture permissions.** On macOS `/dev/bpf*` is root-only until Wireshark's ChmodBPF is
  installed (`brew install --cask wireshark-chmodbpf`, administrator password, then log out and
  in); on Linux give dumpcap `cap_net_raw,cap_net_admin`. Without it the access check and the
  agent report `capture_permission_denied` with that fix. Verified with and without ChmodBPF.
* **Capture scope is per host, plus authorized ports.** If an authorization names no ports,
  every service on that host's addresses is recorded — on loopback or a private address that
  includes unrelated local services (the preview warns). Add ports to the authorization to
  narrow it. STUN/DNS opt-ins are not host-limited (they say so).
* **Capture filters on pipes.** dumpcap does not apply BPF filters to pipe input, so the
  controller re-applies the scope with a TShark display filter before storing anything (recorded
  per capture). Wildcard scope patterns (`*.example.test`) cannot be pre-resolved; captures need
  concrete in-scope host names.
* **Capture size.** Evidence is encrypted in memory, so captures are capped (default 200 MB live
  and import, 20 MB from agents). Very large PCAPs must be split first (`editcap -c`).
* **Capture analysis input.** Validated against synthetic, protocol-correct captures, not yet a
  real StrangerTalk call; QUIC beyond the Initial (encrypted) is reported as QUIC flows only, and
  RTP/DTLS detection on non-standard ports relies on TShark heuristics (`rtp_udp`, `rtp_stun`).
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
