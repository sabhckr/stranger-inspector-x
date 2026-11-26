"""Finding rules: which observations become findings, and how they are described.

Each rule is keyed by ``(observation key, status)``. ``direct`` means the
evidence *is* the weakness (e.g. a header absent from the captured response):
such findings start as ``confirmed`` configuration weaknesses. Everything else
starts as ``potential`` or ``needs_verification`` and only a verification
record can confirm it.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str  # info | low | medium | high | critical
    confidence: str  # low | medium | high
    direct: bool
    method: str
    expected: str
    impact: str
    remediation: str
    false_positives: str
    references: list[str] = field(default_factory=list)


_HDR_FP = ("Observed on the captured response only. A CDN, reverse proxy or other path may set it "
           "differently; re-check the main application routes and API responses.")

RULES: dict[tuple[str, str], Rule] = {
    ("header.hsts", "missing"): Rule(
        "SIX-HTTP-001", "HTTP Strict Transport Security not enabled", "medium", "high", True,
        "configuration_analysis", "Strict-Transport-Security with max-age ≥ 15552000 on HTTPS responses.",
        "First visits and links using http:// can be downgraded or intercepted on hostile networks "
        "(public Wi-Fi), exposing session cookies and allowing content injection.",
        "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` from the edge for "
        "all HTTPS responses; consider preload once every subdomain is HTTPS-only.",
        _HDR_FP, ["https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security"]),
    ("header.hsts", "weak"): Rule(
        "SIX-HTTP-002", "HSTS max-age too short", "low", "high", True, "configuration_analysis",
        "max-age of at least 180 days.", "Protection lapses quickly for infrequent visitors.",
        "Raise max-age to 31536000.", _HDR_FP),
    ("header.hsts", "fail"): Rule(
        "SIX-HTTP-003", "Malformed HSTS header", "medium", "high", True, "configuration_analysis",
        "A valid max-age directive.", "Browsers ignore the header, so HSTS is effectively off.",
        "Fix the header syntax.", _HDR_FP),
    ("csp.absent", "missing"): Rule(
        "SIX-HTTP-010", "No Content Security Policy", "medium", "high", True,
        "configuration_analysis", "An enforced Content-Security-Policy on HTML documents.",
        "Any HTML/script injection bug becomes directly exploitable as XSS; there is no second "
        "line of defence for a chat app that renders user-provided text.",
        "Deploy a nonce- or hash-based CSP (`script-src 'nonce-…' 'strict-dynamic'; object-src "
        "'none'; base-uri 'none'; frame-ancestors 'none'`), starting in report-only mode.",
        _HDR_FP, ["https://web.dev/articles/strict-csp"]),
    ("csp.absent", "weak"): Rule(
        "SIX-HTTP-011", "Content Security Policy is report-only", "low", "high", True,
        "configuration_analysis", "An enforced policy.", "Violations are reported, not blocked.",
        "Promote the policy to Content-Security-Policy once reports are clean.", _HDR_FP),
    ("csp.unsafe_inline", "weak"): Rule(
        "SIX-HTTP-012", "CSP allows unsafe-inline scripts", "medium", "high", True,
        "configuration_analysis", "No 'unsafe-inline' (or a nonce/hash alongside it).",
        "Injected inline scripts execute, largely defeating CSP as XSS mitigation.",
        "Replace 'unsafe-inline' with nonces or hashes.", _HDR_FP),
    ("csp.unsafe_eval", "weak"): Rule(
        "SIX-HTTP-013", "CSP allows unsafe-eval", "low", "high", True, "configuration_analysis",
        "No 'unsafe-eval'.", "String-to-code sinks remain usable for injected payloads.",
        "Remove eval-style code paths and 'unsafe-eval'.", _HDR_FP),
    ("csp.broad_script_source", "weak"): Rule(
        "SIX-HTTP-014", "CSP script sources are overly broad", "medium", "high", True,
        "configuration_analysis", "Script sources limited to specific origins, nonces or hashes.",
        "Scripts from any host matching the wildcard/scheme can run.",
        "Narrow script-src to nonces/hashes with 'strict-dynamic'.", _HDR_FP),
    ("csp.script_src_unrestricted", "fail"): Rule(
        "SIX-HTTP-015", "CSP does not restrict scripts", "medium", "high", True,
        "configuration_analysis", "script-src or default-src present.",
        "The CSP provides no XSS protection.", "Add script-src.", _HDR_FP),
    ("clickjacking.protection", "missing"): Rule(
        "SIX-HTTP-020", "Page can be framed by any site (clickjacking)", "medium", "high", True,
        "configuration_analysis", "CSP frame-ancestors or X-Frame-Options.",
        "A malicious site can embed the app invisibly and trick users into clicks — for a video "
        "chat app, e.g. granting camera/microphone or starting a call.",
        "Send `Content-Security-Policy: frame-ancestors 'none'` (or 'self') and "
        "`X-Frame-Options: DENY` for legacy browsers.", _HDR_FP),
    ("header.x_content_type_options", "missing"): Rule(
        "SIX-HTTP-021", "X-Content-Type-Options: nosniff missing", "low", "high", True,
        "configuration_analysis", "nosniff on all responses.",
        "Browsers may MIME-sniff user-influenced responses into executable types.",
        "Send `X-Content-Type-Options: nosniff`.", _HDR_FP),
    ("header.referrer_policy", "weak"): Rule(
        "SIX-PRIV-001", "Referrer-Policy leaks full URLs to other origins", "low", "high", True,
        "configuration_analysis", "strict-origin-when-cross-origin or stricter.",
        "Paths and query strings (room ids, tokens in URLs) are sent to third parties.",
        "Use `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.", _HDR_FP),
    ("header.permissions_policy", "weak"): Rule(
        "SIX-PRIV-002", "Permissions-Policy grants powerful features to all origins", "medium",
        "high", True, "configuration_analysis", "camera/microphone limited to self.",
        "Embedded third-party frames can request camera/microphone/location.",
        "Use `Permissions-Policy: camera=(self), microphone=(self), geolocation=()`.", _HDR_FP),
    ("cache.sets_cookie_cacheable", "weak"): Rule(
        "SIX-HTTP-030", "Cookie-setting response is cacheable by shared caches", "low", "medium",
        False, "configuration_analysis", "Cache-Control: private or no-store.",
        "A shared cache could store a response with one user's Set-Cookie and serve it to others.",
        "Mark responses that set cookies `Cache-Control: no-store` or `private`.",
        "Many CDNs never cache responses with Set-Cookie regardless of headers; verify the cache "
        "layer's behaviour before treating as exploitable."),
    ("cookie.missing_secure", "missing"): Rule(
        "SIX-COOK-001", "Cookie set without Secure flag", "medium", "high", True,
        "configuration_analysis", "Secure on every cookie set over HTTPS.",
        "The cookie is sent over plain HTTP if the user ever reaches an http:// URL, exposing it "
        "to network attackers.", "Add the Secure attribute (or use the __Host- prefix).",
        "Severity depends on the cookie's purpose; non-sensitive preference cookies are low risk."),
    ("cookie.session_missing_httponly", "missing"): Rule(
        "SIX-COOK-002", "Session-like cookie readable by JavaScript", "medium", "medium", False,
        "configuration_analysis", "HttpOnly on session/authentication cookies.",
        "An XSS bug could read and exfiltrate the session cookie.",
        "Add HttpOnly to session cookies.",
        "The name merely looks session-like; confirm the cookie actually authenticates requests "
        "(compare requests with and without it using a test account)."),
    ("cookie.samesite_none_insecure", "fail"): Rule(
        "SIX-COOK-003", "SameSite=None cookie without Secure", "low", "high", True,
        "configuration_analysis", "SameSite=None only with Secure.",
        "Browsers reject the cookie; functionality relying on it breaks.",
        "Add Secure or change SameSite.", _HDR_FP),
    ("cookie.samesite_unset", "weak"): Rule(
        "SIX-COOK-004", "Session-like cookie relies on default SameSite", "low", "medium", False,
        "configuration_analysis", "Explicit SameSite=Lax or Strict.",
        "Browsers that do not default to Lax will send it on cross-site requests (CSRF).",
        "Set SameSite=Lax (or Strict) explicitly.",
        "Chromium defaults to Lax; impact limited to other engines and the 2-minute Lax+POST window."),
    ("cookie.host_prefix_invalid", "fail"): Rule(
        "SIX-COOK-005", "Invalid __Host- cookie", "low", "high", True, "configuration_analysis",
        "__Host- cookies with Secure, Path=/ and no Domain.", "The browser drops the cookie.",
        "Fix the attributes.", ""),
    ("cookie.secure_prefix_invalid", "fail"): Rule(
        "SIX-COOK-006", "Invalid __Secure- cookie", "low", "high", True, "configuration_analysis",
        "__Secure- cookies with Secure.", "The browser drops the cookie.", "Add Secure.", ""),
    ("cors.wildcard_with_credentials", "fail"): Rule(
        "SIX-CORS-001", "CORS wildcard combined with credentials", "low", "high", True,
        "configuration_analysis", "Specific allowed origins when credentials are allowed.",
        "Browsers block this combination, but it indicates a CORS layer that may reflect origins "
        "elsewhere.", "Allow-list specific origins.", "Run the active CORS probe to confirm."),
    ("cors.reflects_origin_with_credentials", "fail"): Rule(
        "SIX-CORS-002", "CORS reflects arbitrary Origin with credentials", "high", "high", False,
        "controlled_validation", "Untrusted origins are not echoed in Access-Control-Allow-Origin.",
        "Any website can make authenticated requests as the visiting user and read the responses "
        "(data theft, account actions).",
        "Validate Origin against an explicit allow-list; never reflect it.",
        "Confirm with a test account that an authenticated, data-bearing endpoint behaves the same; "
        "a public endpoint that returns no user data has lower impact."),
    ("cors.reflects_origin", "weak"): Rule(
        "SIX-CORS-003", "CORS reflects arbitrary Origin", "low", "high", False,
        "controlled_validation", "Untrusted origins not echoed.",
        "Any website can read responses of this endpoint (without cookies).",
        "Validate Origin against an allow-list.",
        "Only matters if the endpoint returns non-public data or relies on network position."),
    ("mixed_content.active", "fail"): Rule(
        "SIX-HTTP-040", "Active mixed content on HTTPS page", "medium", "high", True,
        "configuration_analysis", "All subresources loaded over HTTPS.",
        "A network attacker can replace the script/frame and take over the page (modern browsers "
        "block it, breaking functionality).", "Load the resource over HTTPS.",
        "Only the initial HTML was scanned; dynamically inserted resources are not covered."),
    ("mixed_content.passive", "weak"): Rule(
        "SIX-HTTP-041", "Passive mixed content on HTTPS page", "low", "high", True,
        "configuration_analysis", "All subresources over HTTPS.",
        "Media can be observed or swapped by a network attacker.", "Use HTTPS URLs.", ""),
    ("transport.https_redirect", "fail"): Rule(
        "SIX-TLS-001", "Plain HTTP does not redirect to HTTPS", "medium", "high", True,
        "protocol_analysis", "http:// immediately 301/308-redirects to https://.",
        "Users who type the bare domain get a cleartext page an attacker can modify.",
        "Redirect all HTTP requests to HTTPS and enable HSTS.", ""),
    ("tls.certificate_invalid", "fail"): Rule(
        "SIX-TLS-002", "TLS certificate failed validation", "high", "high", True,
        "protocol_analysis", "A certificate chain valid for the host name.",
        "Browsers show interstitial warnings; users trained to click through are exposed to MITM.",
        "Install a valid certificate chain for the host.",
        "Validation uses this machine's trust store; a corporate or missing root CA can cause "
        "false positives."),
    ("tls.protocol_version", "fail"): Rule(
        "SIX-TLS-003", "Obsolete TLS protocol negotiated", "medium", "high", True,
        "protocol_analysis", "TLS 1.2 or 1.3.", "Weak protocol versions are vulnerable to "
        "known attacks.", "Disable TLS 1.0/1.1.", ""),
    ("tls.certificate_expiry", "weak"): Rule(
        "SIX-TLS-004", "TLS certificate expires soon", "low", "high", True, "protocol_analysis",
        "More than 21 days of validity.", "Service outage when the certificate expires.",
        "Check automatic renewal.", ""),
    ("tls.certificate_expiry", "fail"): Rule(
        "SIX-TLS-005", "TLS certificate expired", "high", "high", True, "protocol_analysis",
        "A valid certificate.", "Browsers block the site.", "Renew the certificate.", ""),
    ("disclosure.source_map", "exposure"): Rule(
        "SIX-DISC-001", "Public JavaScript source maps", "low", "high", True,
        "configuration_analysis", "Source maps not served publicly in production.",
        "Original source code, comments and internal paths are downloadable, easing discovery of "
        "client-side logic flaws and hidden endpoints.",
        "Stop publishing .map files (or restrict them), e.g. Vite `build.sourcemap: false` or "
        "'hidden'.", "Intentional if the project is open source."),
    ("webrtc.peer_address_in_selected_path", "exposure"): Rule(
        "SIX-RTC-001", "Participants exchange media over each other's real IP addresses", "medium",
        "high", False, "browser_instrumentation",
        "For anonymous stranger chat, media relayed via TURN (iceTransportPolicy 'relay') so "
        "participants do not learn each other's IP address.",
        "A stranger can read the other participant's IP address from their own browser "
        "(chrome://webrtc-internals or getStats) and derive approximate location/ISP, or target "
        "the address. An IP address is not an exact physical location.",
        "Offer or enforce relay-only ICE (`iceTransportPolicy: 'relay'`) with TURN, or strip "
        "non-relay candidates before signaling; document the behaviour in the privacy policy.",
        "The observed address may belong to a VPN, proxy or carrier-grade NAT rather than the "
        "participant. Confirm with a two-device test comparing each device's independently "
        "observed public IP."),
    ("capture.peer_address_on_wire", "exposure"): Rule(
        "SIX-RTC-005", "Media packets travel directly between participants' addresses", "medium",
        "high", False, "packet_capture",
        "For anonymous stranger chat, media relayed via TURN so neither side's packets reach the "
        "other's own address.",
        "The packet capture shows SRTP media exchanged with the remote side's own address rather "
        "than a TURN relay, so each participant can read the other's IP address from their "
        "own network traffic. An IP address is not an exact physical location.",
        "Use relay-only ICE (`iceTransportPolicy: 'relay'`) for stranger sessions, or strip "
        "non-relay candidates before signaling.",
        "The remote address may be a TURN server SIX did not recognise, a VPN exit or carrier "
        "NAT. Confirm with the correlated WebRTC session (selected pair) and the other device's "
        "independently observed public IP."),
    ("webrtc.remote_candidates_exposed", "exposure"): Rule(
        "SIX-RTC-002", "Remote participant's ICE candidates reveal their addresses", "medium",
        "high", False, "browser_instrumentation",
        "Only relay (TURN) candidates are forwarded between anonymous participants.",
        "Even when media ends up relayed, every non-relay candidate the app forwards reveals the "
        "other participant's public and/or LAN addresses.",
        "Filter candidates server-side or use relay-only ICE for stranger sessions.",
        "Confirm by checking that the address matches Device B's independently observed address "
        "(cross-device correlation)."),
    ("webrtc.local_host_address_unobfuscated", "exposure"): Rule(
        "SIX-RTC-003", "Local network address exposed in host candidates", "low", "medium", False,
        "browser_instrumentation", "mDNS-obfuscated host candidates, or none forwarded.",
        "The other participant and the signaling server can learn the device's LAN address, "
        "which aids fingerprinting.",
        "Do not forward host candidates to strangers; use relay-only ICE.",
        "Raw host candidates appear once camera/mic permission is granted (browser behaviour). "
        "Whether they were forwarded must be confirmed from the remote device's export."),
    ("webrtc.ipv6_eui64", "exposure"): Rule(
        "SIX-RTC-004", "MAC-derived IPv6 address exposed", "low", "high", False,
        "browser_instrumentation", "Privacy (temporary) IPv6 addresses.",
        "A stable hardware identifier is exposed and can track the device across networks.",
        "Endpoint: enable IPv6 privacy extensions. App: relay-only ICE.",
        "Depends on the endpoint OS configuration, not only on the application."),
    ("endpoint.ipv6_eui64", "exposure"): Rule(
        "SIX-PRIV-020", "Test device has a MAC-derived (EUI-64) IPv6 address", "low", "medium",
        False, "endpoint_diagnostics",
        "Global IPv6 addresses generated with privacy extensions (RFC 8981) or stable-opaque "
        "identifiers (RFC 7217).",
        "If used for outgoing connections or WebRTC candidates, the address embeds the network "
        "card's hardware address: a stable identifier that follows the device across networks.",
        "Enable IPv6 privacy extensions on the device (e.g. `net.ipv6.conf.*.use_tempaddr=2` on "
        "Linux); for the app, prefer relay-only ICE for anonymous calls.",
        "The OS may hold an EUI-64 address but prefer a temporary one for outgoing traffic. "
        "Verify with the WebRTC analyzer or a public-IP check over IPv6 from this device."),
    ("sdp.unencrypted_media", "fail"): Rule(
        "SIX-RTC-010", "Unencrypted RTP profile in SDP", "high", "high", True, "protocol_analysis",
        "UDP/TLS/RTP/SAVPF (DTLS-SRTP).", "Media could be sent unencrypted.",
        "Use DTLS-SRTP only.", "Browsers refuse non-SRTP media; check non-browser clients."),
    ("sdp.sdes_keys", "fail"): Rule(
        "SIX-RTC-011", "SDES media keys in SDP", "medium", "high", True, "protocol_analysis",
        "DTLS-SRTP key exchange.", "The signaling server can decrypt media.", "Use DTLS-SRTP.", ""),
    ("sdp.candidates_exposed", "exposure"): Rule(
        "SIX-RTC-012", "Non-relay ICE candidates embedded in SDP", "low", "high", False,
        "protocol_analysis", "Relay-only candidates in SDP for anonymous sessions.",
        "Addresses in SDP reach the signaling server and the remote participant.",
        "Use relay-only ICE or filter candidates before forwarding SDP.",
        "This SDP is what the providing device generated/received; confirm that the server "
        "forwards it unchanged."),
    ("webrtc.ice_failed", "fail"): Rule(
        "SIX-RTC-020", "ICE connection failed", "info", "high", True, "browser_instrumentation",
        "ICE reaches 'connected'.", "Users on this network cannot connect.",
        "Check TURN availability (TCP/TLS 443 fallback) and credentials.",
        "May be caused by the test network's firewall."),
    ("websocket.insecure", "fail"): Rule(
        "SIX-HTTP-042", "Unencrypted WebSocket from an HTTPS page", "medium", "high", True,
        "browser_instrumentation", "wss:// for every WebSocket opened by HTTPS pages.",
        "Signaling and chat messages travel in cleartext; anyone on the network path can read "
        "and alter them (e.g. swap ICE candidates or inject messages).",
        "Serve the WebSocket endpoint over TLS and connect with wss://.",
        "Observed via page instrumentation on your own deployment; modern browsers block ws:// "
        "from HTTPS pages, so a failed connection may also appear in the console log."),
    ("capture.plaintext_http", "fail"): Rule(
        "SIX-NET-001", "Application traffic sent over unencrypted HTTP", "medium", "high", True,
        "packet_capture", "All application traffic over HTTPS/WSS (plain HTTP only to redirect).",
        "Request and response headers and bodies (cookies, tokens, messages) are readable and "
        "modifiable by anyone on the network path, e.g. on public Wi-Fi.",
        "Serve the application only over HTTPS, redirect HTTP with 301/308, enable HSTS.",
        "Observed in a packet capture of the test device. A test build or a local proxy may "
        "differ from production; check the production endpoint."),
    ("capture.dns_unexpected_resolver", "weak"): Rule(
        "SIX-NET-002", "Target lookups sent to an unexpected DNS resolver (possible DNS leak)",
        "low", "low", False, "packet_capture",
        "Lookups go only to the resolvers the device is configured with (or the VPN's).",
        "A resolver the user did not choose (e.g. outside a VPN tunnel) learns which services "
        "the device uses.",
        "Endpoint: fix VPN/DNS configuration. App: avoid hard-coded resolvers or DNS-over-HTTPS "
        "endpoints that bypass the user's settings without disclosure.",
        "The agent's resolver list is a snapshot; resolvers can change with the network, and "
        "some OS components use their own resolvers legitimately. Re-run net.dns during the "
        "capture to confirm."),
    ("capture.turn_username_identifier", "exposure"): Rule(
        "SIX-PRIV-031", "TURN username may carry a stable user identifier in cleartext", "low",
        "medium", False, "packet_capture",
        "Ephemeral TURN credentials whose username does not contain a stable user identifier.",
        "TURN USERNAME values are sent unencrypted in every authenticated TURN request (TURN over "
        "UDP/TCP). If '<expiry>:<id>' embeds a user or account id, the TURN operator and network "
        "observers can link a user's sessions and calls.",
        "Use a random per-session value (or an HMAC of the user id with a rotating key) for the "
        "id part of TURN REST credentials, and prefer TURN over TLS (turns:).",
        "The id part may already be random or per-session; compare usernames across two "
        "sessions of the same account. Only the format was inspected; the value is not stored."),
    ("privacy.geolocation_request", "weak"): Rule(
        "SIX-PRIV-010", "Page requests precise geolocation", "low", "medium", False,
        "browser_instrumentation", "No geolocation request for anonymous chat.",
        "If granted, the server (and anyone it shares data with) learns the user's precise "
        "location — far more identifying than an IP address.",
        "Remove the geolocation request, or make it opt-in with a clear purpose.",
        "Seen through page instrumentation; confirm which code path requests it and whether the "
        "result is transmitted (check requests after granting on a test device)."),
    ("storage.token_like_key", "weak"): Rule(
        "SIX-APP-001", "Credential-like value stored in localStorage", "low", "low", False,
        "browser_instrumentation", "Session credentials in HttpOnly cookies, not script-readable "
        "storage.", "An XSS bug could read and exfiltrate the stored value.",
        "Keep session credentials in HttpOnly, Secure, SameSite cookies.",
        "Only key names were inspected (values are never read); the key may hold something "
        "harmless. Verify with a test account."),
}


def rule_for(key: str, status: str) -> Rule | None:
    return RULES.get((key, status))
