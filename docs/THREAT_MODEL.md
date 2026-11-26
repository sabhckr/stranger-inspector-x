# Stranger Inspector X — Threat Model

SIX is itself security-sensitive: it holds evidence about a live system,
credentials for paired devices, and the ability to send traffic to targets.
This document lists what we protect, from whom, and the control for each risk.

## Assets

| Asset | Why it matters |
| --- | --- |
| Evidence store | May contain IP addresses, headers, WebRTC candidates of test devices and test accounts |
| Scope authorizations | Define what SIX is *allowed* to touch; tampering would widen the blast radius |
| Agent credentials | A stolen credential lets an attacker impersonate a test device or request diagnostics |
| Audit log | Proves what SIX did and when |
| Controller API | Can start assessments that send traffic |

## Actors

* **Operator** — trusted, authenticated locally.
* **Paired endpoint agent** — trusted only for its own device's diagnostics.
* **Browser extension** — trusted only for allowlisted-domain metadata.
* **Target application** — untrusted. Its responses are hostile input (huge headers, malformed cookies, script in error pages, redirect loops).
* **Network attacker** between agent and controller.
* **Other local software / websites** on the operator's machine that might call the localhost API.
* **AI provider** — untrusted output; may hallucinate or be prompt-injected by content captured from the target.

## Threats and controls

| # | Threat | Control | Status |
| --- | --- | --- | --- |
| T1 | Assessment sends traffic to a host outside the authorization (typo, redirect to third party, DNS rebinding) | `ScopeGuard.require()` before every request **and on every redirect hop**; redirects are followed manually; out-of-scope hops are recorded, not fetched | phase 2 ✔ |
| T2 | Destructive testing on production | Collector `intrusiveness` vs authorization `max_intrusiveness`; `intrusive` requires `environment=staging` | phase 2 ✔ |
| T3 | Hostile target response exhausts memory or injects into UI | Response body size cap; bodies stored as evidence, never rendered as HTML by the dashboard; headers length-bounded | phase 2 ✔ |
| T4 | Evidence tampering | Content-addressed SHA-256 store, read-only files, `/api/evidence/{id}/verify`; append-only audit chain | phase 2 ✔ |
| T5 | Evidence disclosure at rest | AES-256-GCM encryption for evidence marked sensitive; key in `<data>/secrets/evidence.key` mode 0600 | phase 2 ✔ (key in OS keychain: phase 12) |
| T6 | Secrets leak into logs/reports | Cookie values and `Authorization`/`Set-Cookie`/token-like headers are redacted before persistence; only attributes are analysed | phase 2 ✔ |
| T7 | Cross-site request to the localhost controller (CSRF/DNS rebinding from a website) | API bound to 127.0.0.1; strict CORS allowlist; `Host` header allowlist; operator token required for state-changing calls | phase 2: host + CORS ✔, token: phase 4 |
| T8 | Rogue device pairs as an agent | 120-bit single-use code, 10-minute TTL, stored hashed, cancellable; per-address failure rate limit; device-owner consent required; per-device Ed25519 key; revocation disconnects immediately; re-pairing retires the old agent | phase 4 ✔ |
| T9 | MITM between agent and controller | TLS; controller certificate SHA-256 pinned from the enrollment string and checked before anything is sent; auth signatures bound to that fingerprint | phase 4 ✔ |
| T10 | Agent abused as remote shell | Closed set of nine named operations on both sides (packet capture is opt-in on the device and off by default); parameters validated by controller and agent; network targets must be in scope; owner can disable any op; only fixed, argument-less system tools; every op printed and logged on the device | phase 4 ✔ |
| T11 | Extension monitors unrelated browsing | No host access until the user starts; access requested per origin at start; start refused unless the controller's scope covers the host; content scripts registered for that origin only and unregistered on stop; webRequest filtered to the recorded tab; controller re-checks every event's page/URL against scope; badge + on-page indicator + pause/stop; e2e verifies out-of-scope tab/host data is never stored | phase 7 ✔ |
| T12 | AI invents findings or is prompt-injected by captured content | AI output is advisory, cannot change finding status, must cite evidence ids which are validated; captured content is passed as quoted data | phase 10 |
| T13 | Unverified suspicion reported as confirmed | Finding status machine; only verification records confirm; reports label status explicitly | phase 2 ✔ |
| T14 | Packet capture records unrelated traffic | BPF filter built only from parsed IP addresses of in-scope hosts, limited to the ports the authorizations name (+ explicit DNS/STUN/WebRTC-candidate opt-ins); any-port authorizations on shared (loopback/private) addresses are flagged before starting; the controller re-applies the scope with a TShark display filter before anything becomes evidence and records what it removed; only flows attributable to the scope or a recorded WebRTC session are stored; out-of-scope DNS names, SNI, URLs and TURN usernames are never stored; live counters and an on-device indicator; operator-initiated only, with duration/size limits; every start/stop/refusal audited | phase 5 ✔ |
| T17 | A device uploads a forged, oversized or out-of-scope capture | Uploads accepted only for a sent `capture.packets` job of that agent; ordered chunks, strict base64, a size cap from the job's own limit; SHA-256 and size checked against the agent's result; addresses reported by the device must parse as IPs and belong to the requested hosts; the scope is re-applied before storing; partial uploads deleted on failure or disconnect. Device-captured data is labelled as recorded by that device (it can lie about its own traffic, not widen scope) | phase 5 ✔ |
| T18 | Captures misread as decrypted content | TLS/QUIC/DTLS/SRTP payloads are never shown as data; flows and packets show observable metadata only and say so | phase 5 ✔ |
| T15 | Agent gateway exposed on the LAN is attacked | Separate app serving only the agent channel; TLS-only; Origin-bearing (browser) requests refused; message size cap; auth timeout; no dashboard API on that port | phase 4 ✔ |
| T16 | Agent contacts third parties without the owner knowing | IP-echo and STUN endpoints only if approved on the device; none by default; IP-echo answers stripped to IP/ASN/org/country | phase 4 ✔ |

## Out of scope for SIX (will not be built)

Stealth, persistence, credential theft, session hijacking, arbitrary command
execution, destructive payloads, unrestricted exploitation of live sites,
CAPTCHA/bot-detection bypass.
