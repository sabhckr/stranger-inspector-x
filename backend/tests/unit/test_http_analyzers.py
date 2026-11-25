from strangerx.analyzers.base import HttpExchange
from strangerx.analyzers.cookies import analyze_cookies, parse_set_cookie
from strangerx.analyzers.csp import evaluate_csp
from strangerx.analyzers.http_security import (
    analyze_cors_probe,
    analyze_headers,
    analyze_http_upgrade,
    analyze_mixed_content,
    third_party_origins,
)
from strangerx.core.redact import redact_set_cookie


def ex(headers, url="https://app.example.com/", body=b"", status=200):
    h = [("content-type", "text/html; charset=utf-8"), *headers]
    return HttpExchange(url=url, status=status, headers=h, body=body, evidence_id="ev_1")


def keyed(obs):
    return {(o.key, o.status) for o in obs}


def test_bare_response_reports_missing_protections():
    k = keyed(analyze_headers(ex([])))
    assert ("header.hsts", "missing") in k
    assert ("csp.absent", "missing") in k
    assert ("clickjacking.protection", "missing") in k
    assert ("header.x_content_type_options", "missing") in k
    assert ("header.referrer_policy", "missing") in k
    assert ("header.permissions_policy", "missing") in k


def test_hardened_response_passes():
    h = [("strict-transport-security", "max-age=63072000; includeSubDomains; preload"),
         ("content-security-policy", "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic';"
          " object-src 'none'; base-uri 'none'; frame-ancestors 'none'"),
         ("x-content-type-options", "nosniff"), ("referrer-policy", "no-referrer"),
         ("permissions-policy", "camera=(self), microphone=(self), geolocation=()")]
    obs = analyze_headers(ex(h))
    assert all(o.status == "pass" for o in obs), [(o.key, o.status) for o in obs]
    assert all(o.evidence_ids == ["ev_1"] for o in obs)


def test_hsts_short_and_malformed():
    assert ("header.hsts", "weak") in keyed(analyze_headers(ex([("strict-transport-security", "max-age=300")])))
    assert ("header.hsts", "fail") in keyed(analyze_headers(ex([("strict-transport-security", "includeSubDomains")])))


def test_hsts_not_evaluated_on_plain_http():
    assert not any(o.key == "header.hsts" for o in analyze_headers(ex([], url="http://x.test/")))


def test_csp_weaknesses():
    r = evaluate_csp("script-src 'self' 'unsafe-inline' 'unsafe-eval' https:")
    keys = {i.key for i in r.issues}
    assert {"csp.unsafe_inline", "csp.unsafe_eval", "csp.broad_script_source", "csp.object_src",
            "csp.base_uri", "csp.frame_ancestors"} <= keys
    # unsafe-inline is ignored by browsers when a nonce is present
    r2 = evaluate_csp("script-src 'nonce-x' 'unsafe-inline'; object-src 'none'; base-uri 'self'")
    assert "csp.unsafe_inline" not in {i.key for i in r2.issues}
    # first occurrence of a directive wins
    assert evaluate_csp("script-src 'self'; script-src *").directives["script-src"] == ["'self'"]


def test_report_only_csp_is_weak():
    k = keyed(analyze_headers(ex([("content-security-policy-report-only", "default-src 'self'")])))
    assert ("csp.absent", "weak") in k


def test_permissions_policy_wildcard_camera():
    k = keyed(analyze_headers(ex([("permissions-policy", "camera=*, microphone=(self)")])))
    assert ("header.permissions_policy", "weak") in k


def test_version_disclosure():
    k = keyed(analyze_headers(ex([("server", "nginx/1.25.3"), ("x-powered-by", "Express")])))
    assert ("disclosure.server", "info") in k
    assert not any(key.startswith("disclosure.x_powered_by") for key, _ in k)  # no version


def test_cookie_parsing_and_redaction():
    raw = "connect.sid=s%3Aabcdef123456; Path=/; Expires=Wed, 01 Jan 2027 00:00:00 GMT"
    red = redact_set_cookie(raw)
    assert "abcdef" not in red and "len=" in red
    c = parse_set_cookie(red)
    assert c and c.name == "connect.sid" and c.value_length == len("s%3Aabcdef123456")
    assert c.session_like and c.persistent and not c.secure


def test_cookie_findings():
    h = [("set-cookie", redact_set_cookie("session=abc; Path=/")),
         ("set-cookie", redact_set_cookie("__Host-id=1; Path=/; Domain=example.com; Secure")),
         ("set-cookie", redact_set_cookie("theme=dark; Secure; SameSite=Lax")),
         ("set-cookie", redact_set_cookie("x=1; SameSite=None"))]
    k = keyed(analyze_cookies(ex(h)))
    assert ("cookie.missing_secure", "missing") in k
    assert ("cookie.session_missing_httponly", "missing") in k
    assert ("cookie.samesite_unset", "weak") in k
    assert ("cookie.host_prefix_invalid", "fail") in k
    assert ("cookie.samesite_none_insecure", "fail") in k
    assert ("cookie.ok", "pass") in k  # theme cookie


def test_mixed_content_active_vs_passive():
    body = (b'<html><script src="http://cdn.example.net/a.js"></script>'
            b'<img src="http://img.example.net/x.png"><link rel="icon" href="http://x/y.ico">'
            b'<script src="/ok.js"></script></html>')
    k = keyed(analyze_mixed_content(ex([], body=body)))
    assert ("mixed_content.active", "fail") in k
    assert ("mixed_content.passive", "weak") in k
    assert len([1 for key, _ in k if key.startswith("mixed")]) == 2  # icon link ignored


def test_hostile_html_does_not_crash():
    analyze_mixed_content(ex([], body=b"<<<script src=\x00\xff>" * 1000))


def test_third_party_origins():
    body = b'<script src="https://www.googletagmanager.com/gtm.js"></script><img src="/a.png">'
    assert third_party_origins(ex([], body=body)) == ["www.googletagmanager.com"]


def test_http_upgrade():
    redirect = HttpExchange("http://app.example.com/", 301,
                            [("location", "https://app.example.com/")], evidence_id="e")
    assert ("transport.https_redirect", "pass") in keyed(analyze_http_upgrade("http://app.example.com/", [redirect], None))
    served = HttpExchange("http://app.example.com/", 200, [], evidence_id="e")
    assert ("transport.https_redirect", "fail") in keyed(analyze_http_upgrade("http://app.example.com/", [served], None))
    assert ("transport.http_unreachable", "info") in keyed(analyze_http_upgrade("http://x/", [], "ConnectError"))


def test_cors_probe_reflection():
    o = "https://six-cors-probe.invalid"
    r = ex([("access-control-allow-origin", o), ("access-control-allow-credentials", "true")])
    assert ("cors.reflects_origin_with_credentials", "fail") in keyed(analyze_cors_probe(r, o))
    assert ("cors.probe", "pass") in keyed(analyze_cors_probe(ex([]), o))
