"""HTTP surface module (intrusiveness: safe).

Makes only the requests a normal browser visit would: GET the target page,
GET the plain-HTTP variant (if authorized), a TLS handshake, and GET a bounded
number of same-origin scripts and their source maps.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

from strangerx.analyzers.base import Obs
from strangerx.analyzers.cookies import analyze_cookies
from strangerx.analyzers.http_security import (
    analyze_headers,
    analyze_http_upgrade,
    analyze_mixed_content,
    analyze_source_map,
    extract_refs,
    third_party_origins,
)
from strangerx.analyzers.tls import analyze_tls
from strangerx.collectors.http import HttpCollector, collect_tls, same_origin
from strangerx.core.errors import ScopeViolation
from strangerx.core.scope import Intrusiveness
from strangerx.modules.base import ModuleContext, ModuleOutput

MAX_SCRIPTS = 8
_SMURL = re.compile(rb"//[#@]\s*sourceMappingURL=([^\s'\"]+)\s*$", re.MULTILINE)


class HttpSurfaceModule:
    name = "http_surface"
    title = "HTTP & browser security surface"
    description = ("Security headers, CSP, cookies, HTTPS upgrade, TLS certificate, mixed "
                   "content, third-party origins and public source maps.")
    intrusiveness = Intrusiveness.safe
    target_kinds = ("web_app", "api", "signaling")

    def run(self, ctx: ModuleContext) -> ModuleOutput:
        out = ModuleOutput()
        url = ctx.target.base_url
        with HttpCollector(ctx.guard, ctx.settings, ctx.sink, ctx.transport) as http:
            res = http.fetch(url)
            for ex in res.chain:
                ctx.publish("http.response", f"GET {ex.url} → {ex.status}",
                            data={"url": ex.url, "status": ex.status,
                                  "http_version": ex.http_version},
                            evidence_ids=[ex.evidence_id] if ex.evidence_id else [])
            if res.blocked_redirect:
                out.observations.append(Obs(
                    "http_surface", "http_security", "redirect.out_of_scope", "info", url,
                    f"Redirect to {res.blocked_redirect} was not followed: {res.blocked_reason}",
                    {"location": res.blocked_redirect}, [],
                    [res.chain[-1].evidence_id] if res.chain[-1].evidence_id else []))
            if res.error:
                out.errors.append({"step": "fetch", "url": url, "error": res.error})
            final = res.final
            if final is None:
                out.summary = {"fetched": 0}
                return out
            ctx.check_cancel()
            out.observations += analyze_headers(final)
            for ex in res.chain:
                out.observations += analyze_cookies(ex)
            out.observations += analyze_mixed_content(final)
            tp = third_party_origins(final)
            if tp:
                out.observations.append(Obs(
                    "http_surface", "privacy", "privacy.third_party_origins", "info", final.url,
                    f"The initial HTML loads resources from {len(tp)} third-party host(s); each "
                    "learns the visitor's IP address, user agent and (subject to "
                    "Referrer-Policy) the page URL.", {"hosts": tp}, ["third_party"],
                    [final.evidence_id] if final.evidence_id else []))
            ctx.check_cancel()
            out.observations += self._upgrade(ctx, http, url, out)
            ctx.check_cancel()
            out.observations += self._tls(ctx, final.url, out)
            ctx.check_cancel()
            out.observations += self._source_maps(ctx, http, final, out)
        out.summary = {"chain": [{"url": e.url, "status": e.status} for e in res.chain],
                       "observations": len(out.observations), "errors": len(out.errors)}
        return out

    def _upgrade(self, ctx: ModuleContext, http: HttpCollector, url: str,
                 out: ModuleOutput) -> list[Obs]:
        parts = urlsplit(url)
        if parts.scheme != "https":
            return []
        plain = urlunsplit(("http", parts.hostname or "", parts.path or "/", parts.query, ""))
        decision = ctx.guard.evaluate(plain)
        if not decision.allowed:
            out.errors.append({"step": "http_upgrade", "skipped": True,
                               "reason": f"plain-HTTP check skipped: {decision.reason}"})
            return []
        res = http.fetch(plain, follow_redirects=False, store_body=False)
        return analyze_http_upgrade(plain, res.chain, res.error if not res.chain else None)

    def _tls(self, ctx: ModuleContext, url: str, out: ModuleOutput) -> list[Obs]:
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            return []
        port = parts.port or 443
        try:
            info, ev = (ctx.tls_fn or collect_tls)(ctx.guard, parts.hostname, port,
                                   ctx.settings.http_timeout_seconds, ctx.sink)
        except ScopeViolation as exc:
            out.errors.append({"step": "tls", "error": exc.to_dict()})
            return []
        ctx.publish("tls.handshake", f"TLS {parts.hostname}:{port} {info.get('version') or 'failed'}",
                    data={k: info.get(k) for k in ("version", "cipher", "alpn", "error")},
                    evidence_ids=[ev])
        return analyze_tls(parts.hostname, port, info, ev)

    def _source_maps(self, ctx: ModuleContext, http: HttpCollector, final: Any,
                     out: ModuleOutput) -> list[Obs]:
        if not final.is_html:
            return []
        obs: list[Obs] = []
        scripts = [urljoin(final.url, s) for s in extract_refs(final).scripts]
        scripts = [s for s in dict.fromkeys(scripts) if same_origin(s, final.url)][:MAX_SCRIPTS]
        for script in scripts:
            ctx.check_cancel()
            if not ctx.guard.evaluate(script).allowed:
                continue
            res = http.fetch(script, follow_redirects=False, store_body=False)
            js = res.final
            if js is None or js.status != 200:
                continue
            map_ref = js.header("sourcemap") or js.header("x-sourcemap")
            if not map_ref:
                m = _SMURL.search(js.body[-4096:])
                map_ref = m.group(1).decode("latin-1") if m else None
            if not map_ref or map_ref.startswith("data:"):
                continue
            map_url = urljoin(script, map_ref)
            if not ctx.guard.evaluate(map_url).allowed:
                continue
            mres = http.fetch(map_url, follow_redirects=False, store_body=False,
                              max_body=8 * 1024 * 1024)
            mx = mres.final
            if mx is None:
                continue
            looks, n = False, 0
            if mx.status == 200:
                try:
                    doc = json.loads(mx.body)
                    looks = isinstance(doc, dict) and "mappings" in doc
                    n = len(doc.get("sources", [])) if looks else 0
                except (ValueError, UnicodeDecodeError):
                    looks = False
            obs += analyze_source_map(script, map_url, mx.status, looks, n, mx.evidence_id)
        return obs
