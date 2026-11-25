from __future__ import annotations

import socket
import statistics
import time
from typing import Any
from urllib.parse import urlsplit

from six_agent.ops.netutil import OpError


def summarize(samples: list[float | None]) -> dict[str, Any]:
    ok = [s for s in samples if s is not None]
    failed = len(samples) - len(ok)
    return {"samples": samples, "ok": len(ok), "failed": failed,
            "min_ms": round(min(ok), 1) if ok else None,
            "avg_ms": round(statistics.fmean(ok), 1) if ok else None,
            "max_ms": round(max(ok), 1) if ok else None,
            "p50_ms": round(statistics.median(ok), 1) if ok else None,
            "loss_pct": round(100 * failed / len(samples), 1) if samples else None}


def latency(params: dict[str, Any], _ctx: dict[str, Any]) -> dict[str, Any]:
    parts = urlsplit(str(params.get("url", "")))
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise OpError("bad_params", "url must be an http(s) URL")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    n = int(params.get("samples", 5))
    samples: list[float | None] = []
    for i in range(n):
        t0 = time.perf_counter()
        try:
            with socket.create_connection((parts.hostname, port), timeout=3.0):
                samples.append(round((time.perf_counter() - t0) * 1000, 2))
        except OSError:
            samples.append(None)
        if i < n - 1:
            time.sleep(0.2)
    return {"target": f"{parts.hostname}:{port}", **summarize(samples)}
