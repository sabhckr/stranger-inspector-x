"""CORS origin-reflection probe (intrusiveness: active).

Sends one GET with a foreign ``Origin`` header to the target URL. The request
is otherwise identical to a normal page load and carries no credentials; it
cannot change server state. Requires an authorization with
``max_intrusiveness >= active``.
"""

from __future__ import annotations

from strangerx.analyzers.http_security import analyze_cors_probe
from strangerx.collectors.http import HttpCollector
from strangerx.core.scope import Intrusiveness
from strangerx.modules.base import ModuleContext, ModuleOutput

PROBE_ORIGIN = "https://six-cors-probe.invalid"


class CorsProbeModule:
    name = "cors_probe"
    title = "CORS origin reflection probe"
    description = "One GET with an untrusted Origin header; checks whether it is trusted."
    intrusiveness = Intrusiveness.active
    target_kinds = ("web_app", "api", "signaling")

    def run(self, ctx: ModuleContext) -> ModuleOutput:
        out = ModuleOutput()
        with HttpCollector(ctx.guard, ctx.settings, ctx.sink, ctx.transport) as http:
            res = http.fetch(ctx.target.base_url, intrusiveness=self.intrusiveness,
                             headers={"Origin": PROBE_ORIGIN}, follow_redirects=False,
                             store_body=False)
        if res.final is None:
            out.errors.append({"step": "cors_probe", "error": res.error})
            return out
        ctx.publish("http.response", f"CORS probe {res.final.url} → {res.final.status}",
                    data={"url": res.final.url, "status": res.final.status,
                          "origin": PROBE_ORIGIN},
                    evidence_ids=[res.final.evidence_id] if res.final.evidence_id else [])
        out.observations = analyze_cors_probe(res.final, PROBE_ORIGIN)
        out.summary = {"status": res.final.status,
                       "allow_origin": res.final.header("access-control-allow-origin")}
        return out
