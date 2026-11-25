"""HTTP response security analysis: headers, CSP, framing, caching, disclosure, mixed content,
transport upgrade and CORS."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit

from strangerx.analyzers.base import HttpExchange, Obs
from strangerx.analyzers.csp import evaluate_csp

HSTS_MIN_SECONDS = 180 * 24 * 3600
_VERSION = re.compile(r"\d+\.\d+")
A = "http_headers"


def _ev(ex: HttpExchange) -> list[str]:
    return [ex.evidence_id] if ex.evidence_id else []


def _o(ex: HttpExchange, key: str, status: str, detail: str, data: dict[str, Any] | None = None,
       analyzer: str = A, category: str = "http_security") -> Obs:
    return Obs(analyzer, category, key, status, ex.url, detail, data or {}, ["application_server"],
               _ev(ex))  # type: ignore[arg-type]


def analyze_headers(ex: HttpExchange) -> list[Obs]:
    out: list[Obs] = []
    out += _hsts(ex)
    out += _csp(ex)
    out += _framing(ex)
    xcto = (ex.header("x-content-type-options") or "").strip().lower()
    if xcto == "nosniff":
        out.append(_o(ex, "header.x_content_type_options", "pass", "X-Content-Type-Options: nosniff"))
    else:
        out.append(_o(ex, "header.x_content_type_options", "missing",
                      "X-Content-Type-Options: nosniff is not set.", {"value": xcto or None}))
    out += _referrer(ex)
    out += _permissions(ex)
    out += _cache(ex)
    out += _disclosure(ex)
    out += _cors_passive(ex)
    return out


def _hsts(ex: HttpExchange) -> list[Obs]:
    if not ex.is_https:
        return []
    raw = ex.header("strict-transport-security")
    if not raw:
        return [_o(ex, "header.hsts", "missing", "Strict-Transport-Security is not set on an "
                   "HTTPS response.")]
    m = re.search(r"max-age\s*=\s*\"?(\d+)", raw, re.IGNORECASE)
    max_age = int(m.group(1)) if m else None
    data = {"value": raw, "max_age": max_age,
            "include_subdomains": "includesubdomains" in raw.lower(),
            "preload": "preload" in raw.lower()}
    if max_age is None:
        return [_o(ex, "header.hsts", "fail", "HSTS header has no valid max-age; browsers ignore "
                   "it.", data)]
    if max_age < HSTS_MIN_SECONDS:
        return [_o(ex, "header.hsts", "weak", f"HSTS max-age is {max_age}s (< 180 days).", data)]
    return [_o(ex, "header.hsts", "pass", f"HSTS max-age={max_age}.", data)]


def _csp(ex: HttpExchange) -> list[Obs]:
    if not ex.is_html:
        return []
    enforced = ex.header_all("content-security-policy")
    report_only = ex.header_all("content-security-policy-report-only")
    if not enforced:
        status = "weak" if report_only else "missing"
        detail = ("Only Content-Security-Policy-Report-Only is set; nothing is enforced."
                  if report_only else "No Content-Security-Policy is set on an HTML response.")
        return [_o(ex, "csp.absent", status, detail, {"report_only": report_only})]
    out = []
    # Multiple enforced policies all apply; evaluate the first and note the rest.
    report = evaluate_csp(enforced[0])
    data = {"policy": enforced[0], "additional_policies": len(enforced) - 1,
            "directives": list(report.directives)}
    for issue in report.issues:
        out.append(_o(ex, issue.key, issue.status, issue.detail, data))
    if not report.issues:
        out.append(_o(ex, "csp.policy", "pass", "CSP is present with no common weaknesses.", data))
    return out


def _framing(ex: HttpExchange) -> list[Obs]:
    if not ex.is_html:
        return []
    xfo = (ex.header("x-frame-options") or "").strip().lower()
    fa = None
    for policy in ex.header_all("content-security-policy"):
        for part in policy.split(";"):
            tokens = part.strip().split()
            if tokens and tokens[0].lower() == "frame-ancestors":
                fa = tokens[1:]
    data = {"x_frame_options": xfo or None, "frame_ancestors": fa}
    if fa is not None:
        if "*" in fa:
            return [_o(ex, "clickjacking.protection", "weak", "frame-ancestors allows any origin.",
                        data)]
        return [_o(ex, "clickjacking.protection", "pass", "CSP frame-ancestors restricts framing.",
                   data)]
    if xfo in ("deny", "sameorigin"):
        return [_o(ex, "clickjacking.protection", "pass", f"X-Frame-Options: {xfo}", data)]
    return [_o(ex, "clickjacking.protection", "missing",
               "Neither CSP frame-ancestors nor X-Frame-Options restricts framing.", data)]


def _referrer(ex: HttpExchange) -> list[Obs]:
    rp = (ex.header("referrer-policy") or "").strip().lower()
    # Last recognised token wins.
    policy = rp.split(",")[-1].strip() if rp else ""
    if not policy:
        return [_o(ex, "header.referrer_policy", "missing",
                   "Referrer-Policy is not set; modern browsers default to "
                   "strict-origin-when-cross-origin.", category="privacy")]
    if policy in ("unsafe-url", "no-referrer-when-downgrade", "origin-when-cross-origin"):
        return [_o(ex, "header.referrer_policy", "weak",
                   f"Referrer-Policy '{policy}' sends full URLs (path and query) to other origins.",
                   {"value": policy}, category="privacy")]
    return [_o(ex, "header.referrer_policy", "pass", f"Referrer-Policy: {policy}",
               {"value": policy}, category="privacy")]


def _permissions(ex: HttpExchange) -> list[Obs]:
    if not ex.is_html:
        return []
    pp = ex.header("permissions-policy")
    if not pp:
        return [_o(ex, "header.permissions_policy", "missing",
                   "Permissions-Policy is not set; embedded third-party frames may request "
                   "camera, microphone and other powerful features.", category="privacy")]
    feats = {}
    for part in pp.split(","):
        k, _, v = part.strip().partition("=")
        if k:
            feats[k.strip().lower()] = v.strip()
    wide = [f for f in ("camera", "microphone", "geolocation", "display-capture")
            if feats.get(f, "").strip() == "*"]
    if wide:
        return [_o(ex, "header.permissions_policy", "weak",
                   f"Permissions-Policy grants {', '.join(wide)} to every origin.",
                   {"features": feats}, category="privacy")]
    return [_o(ex, "header.permissions_policy", "pass", "Permissions-Policy is set.",
               {"features": feats}, category="privacy")]


def _cache(ex: HttpExchange) -> list[Obs]:
    if not ex.header_all("set-cookie"):
        return []
    cc = (ex.header("cache-control") or "").lower()
    if "no-store" in cc or "private" in cc:
        return []
    return [_o(ex, "cache.sets_cookie_cacheable", "weak",
               "A response that sets cookies is not marked Cache-Control: private/no-store; a "
               "shared cache could store and replay it.", {"cache_control": cc or None})]


def _disclosure(ex: HttpExchange) -> list[Obs]:
    out = []
    for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
                 "x-generator", "via"):
        v = ex.header(name)
        if v and _VERSION.search(v):
            out.append(_o(ex, f"disclosure.{name.replace('-', '_')}", "info",
                          f"{name} header discloses a version: '{v[:120]}'.",
                          {"header": name, "value": v[:200]}))
    return out


def _cors_passive(ex: HttpExchange) -> list[Obs]:
    acao = ex.header("access-control-allow-origin")
    if not acao:
        return []
    acac = (ex.header("access-control-allow-credentials") or "").strip().lower() == "true"
    data = {"allow_origin": acao, "allow_credentials": acac}
    if acao.strip() == "*" and acac:
        return [_o(ex, "cors.wildcard_with_credentials", "fail",
                   "ACAO '*' combined with Allow-Credentials: true (browsers refuse it, but it "
                   "signals a misconfigured CORS layer).", data)]
    if acao.strip() == "*":
        return [_o(ex, "cors.wildcard", "info",
                   "Access-Control-Allow-Origin: * (fine for public, non-credentialed data).",
                   data)]
    return []


def analyze_cors_probe(ex: HttpExchange, probe_origin: str) -> list[Obs]:
    """Evaluate a response to a request that carried a foreign ``Origin``."""
    acao = (ex.header("access-control-allow-origin") or "").strip()
    acac = (ex.header("access-control-allow-credentials") or "").strip().lower() == "true"
    data = {"probe_origin": probe_origin, "allow_origin": acao or None,
            "allow_credentials": acac, "vary": ex.header("vary")}
    if acao == probe_origin:
        key = "cors.reflects_origin_with_credentials" if acac else "cors.reflects_origin"
        detail = (f"The server echoed the untrusted Origin {probe_origin} in ACAO"
                  + (" and allows credentials." if acac else "."))
        return [_o(ex, key, "fail" if acac else "weak", detail, data, analyzer="cors_probe")]
    if acao == "null" and acac:
        return [_o(ex, "cors.null_origin_with_credentials", "weak",
                   "ACAO 'null' with credentials.", data, analyzer="cors_probe")]
    return [_o(ex, "cors.probe", "pass", f"The untrusted Origin {probe_origin} was not trusted.",
               data, analyzer="cors_probe")]


# --------------------------------------------------------------------------- mixed content


class _RefCollector(HTMLParser):
    ACTIVE = {("script", "src"), ("iframe", "src"), ("frame", "src"), ("object", "data"),
              ("embed", "src"), ("link", "href"), ("form", "action")}
    PASSIVE = {("img", "src"), ("audio", "src"), ("video", "src"), ("source", "src"),
               ("video", "poster")}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.refs: list[tuple[str, str, str]] = []  # (tag, url, active|passive)
        self.scripts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        for attr, val in a.items():
            if not val:
                continue
            if (tag, attr) in self.ACTIVE:
                if tag == "link" and a.get("rel", "").lower() not in ("stylesheet", "preload",
                                                                      "modulepreload", "import"):
                    continue
                self.refs.append((tag, val, "active"))
            elif (tag, attr) in self.PASSIVE:
                self.refs.append((tag, val, "passive"))


def extract_refs(ex: HttpExchange) -> _RefCollector:
    parser = _RefCollector()
    try:
        parser.feed(ex.body.decode("utf-8", errors="replace"))
        parser.close()
    except Exception:  # noqa: BLE001, S110 - hostile HTML must never crash analysis
        pass
    return parser


def analyze_mixed_content(ex: HttpExchange) -> list[Obs]:
    if not ex.is_https or not ex.is_html or not ex.body:
        return []
    refs = extract_refs(ex).refs
    out = []
    for tag, url, kind in refs:
        absolute = urljoin(ex.url, url)
        if absolute.lower().startswith("http://"):
            out.append(_o(ex, f"mixed_content.{kind}", "fail" if kind == "active" else "weak",
                          f"HTTPS page references <{tag}> over plain HTTP: {absolute[:200]}",
                          {"tag": tag, "url": absolute[:500], "kind": kind,
                           "body_truncated": ex.body_truncated}, analyzer="mixed_content"))
    return out


def third_party_origins(ex: HttpExchange) -> list[str]:
    if not ex.is_html or not ex.body:
        return []
    own = urlsplit(ex.url).hostname or ""
    hosts = set()
    for _, url, _ in extract_refs(ex).refs:
        h = urlsplit(urljoin(ex.url, url)).hostname
        if h and h != own and not h.endswith("." + own):
            hosts.add(h)
    return sorted(hosts)


# --------------------------------------------------------------------------- transport upgrade


def analyze_http_upgrade(http_url: str, chain: list[HttpExchange], error: str | None) -> list[Obs]:
    """Did the plain-HTTP URL immediately redirect to HTTPS?"""
    asset = http_url
    if error:
        return [Obs("transport", "http_security", "transport.http_unreachable", "info", asset,
                    f"Plain HTTP was not reachable ({error}); nothing is served over cleartext.",
                    {"error": error}, ["network_path"])]
    if not chain:
        return []
    first = chain[0]
    data = {"chain": [{"url": c.url, "status": c.status, "location": c.header("location")}
                      for c in chain]}
    ev = [c.evidence_id for c in chain if c.evidence_id]
    loc = first.header("location") or ""
    if first.status in (301, 302, 303, 307, 308) and urljoin(first.url, loc).startswith("https://"):
        status = "pass" if first.status in (301, 308) else "weak"
        detail = (f"HTTP redirects to HTTPS with {first.status}."
                  + ("" if status == "pass" else " A permanent (301/308) redirect is preferable."))
        return [Obs("transport", "http_security", "transport.https_redirect", status, asset,
                    detail, data, ["network_path"], ev)]  # type: ignore[arg-type]
    return [Obs("transport", "http_security", "transport.https_redirect", "fail", asset,
                f"Plain HTTP responded {first.status} without redirecting to HTTPS; content and "
                "cookies can be served over cleartext.", data, ["network_path"], ev)]


# --------------------------------------------------------------------------- source maps


def analyze_source_map(script_url: str, map_url: str, status: int, looks_like_map: bool,
                       sources_count: int, evidence_id: str | None) -> list[Obs]:
    if status == 200 and looks_like_map:
        return [Obs("source_maps", "disclosure", "disclosure.source_map", "exposure", map_url,
                    f"A public source map for {script_url} exposes {sources_count} original "
                    "source files.", {"script": script_url, "map": map_url,
                                      "sources_count": sources_count},
                    ["application_server"], [evidence_id] if evidence_id else [])]
    return []
