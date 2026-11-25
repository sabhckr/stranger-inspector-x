"""Scope-guarded HTTP and TLS collectors.

* Redirects are followed manually; every hop passes ``ScopeGuard.require``. An
  out-of-scope ``Location`` is recorded, never fetched.
* Response bodies are streamed with a hard size cap.
* ``Set-Cookie``/``Authorization`` values are redacted *before* the exchange
  leaves this module, so analyzers and evidence never hold secret values.
"""

from __future__ import annotations

import hashlib
import json
import socket
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from strangerx.analyzers.base import HttpExchange
from strangerx.core.errors import ScopeViolation
from strangerx.core.redact import redact_header
from strangerx.core.scope import Intrusiveness, ScopeGuard
from strangerx.core.settings import Settings

# sink(data, media_type, kind, description) -> evidence id
EvidenceSink = Callable[[bytes, str, str, str], str]


@dataclass
class FetchResult:
    chain: list[HttpExchange] = field(default_factory=list)
    error: str | None = None
    blocked_redirect: str | None = None
    blocked_reason: str | None = None

    @property
    def final(self) -> HttpExchange | None:
        return self.chain[-1] if self.chain else None


class HttpCollector:
    name = "http"

    def __init__(self, guard: ScopeGuard, settings: Settings, sink: EvidenceSink,
                 transport: httpx.BaseTransport | None = None) -> None:
        self.guard = guard
        self.settings = settings
        self.sink = sink
        self._client = httpx.Client(
            follow_redirects=False,
            timeout=settings.http_timeout_seconds,
            headers={"User-Agent": settings.user_agent},
            transport=transport,
            http2=False,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> HttpCollector:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def fetch(self, url: str, *, intrusiveness: Intrusiveness = Intrusiveness.safe,
              headers: dict[str, str] | None = None, follow_redirects: bool = True,
              store_body: bool = True, max_body: int | None = None) -> FetchResult:
        result = FetchResult()
        current = url
        seen: set[str] = set()
        for _hop in range(self.settings.http_max_redirects + 1):
            try:
                self.guard.require(current, intrusiveness)
            except ScopeViolation as exc:
                if not result.chain:
                    raise
                result.blocked_redirect, result.blocked_reason = current, exc.message
                return result
            if current in seen:
                result.error = f"redirect loop at {current}"
                return result
            seen.add(current)
            try:
                ex = self._one(current, headers or {}, store_body, max_body)
            except httpx.HTTPError as exc:
                result.error = f"{type(exc).__name__}: {exc}"
                return result
            result.chain.append(ex)
            loc = ex.header("location")
            if not follow_redirects or ex.status not in (301, 302, 303, 307, 308) or not loc:
                return result
            current = urljoin(current, loc)
        result.error = f"more than {self.settings.http_max_redirects} redirects"
        return result

    def _one(self, url: str, headers: dict[str, str], store_body: bool,
             max_body: int | None) -> HttpExchange:
        cap = max_body or self.settings.http_max_body_bytes
        started = time.perf_counter()
        with self._client.stream("GET", url, headers=headers) as resp:
            body = bytearray()
            truncated = False
            for chunk in resp.iter_bytes():
                body.extend(chunk)
                if len(body) > cap:
                    truncated = True
                    del body[cap:]
                    break
            elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
            raw_headers = [(k.decode("latin-1"), v.decode("latin-1"))
                           for k, v in resp.headers.raw]
            http_version = resp.http_version
            status = resp.status_code
        redacted = [(k, redact_header(k, v)) for k, v in raw_headers]
        body_bytes = bytes(body)
        ct = next((v for k, v in redacted if k.lower() == "content-type"), "")
        record = {
            "request": {"method": "GET", "url": url,
                        "headers": {k: redact_header(k, v) for k, v in headers.items()}},
            "response": {"status": status, "http_version": http_version, "headers": redacted,
                         "body_sha256": hashlib.sha256(body_bytes).hexdigest(),
                         "body_size": len(body_bytes), "body_truncated": truncated,
                         "elapsed_ms": elapsed_ms},
            "collected_at": datetime.now(UTC).isoformat(),
            "collector": "http",
        }
        ev = self.sink(json.dumps(record, indent=2).encode(), "application/json",
                       "http_exchange", f"GET {url} → {status}")
        if store_body and body_bytes:
            self.sink(body_bytes, ct.split(";")[0].strip() or "application/octet-stream",
                      "http_body", f"Response body of GET {url}")
        return HttpExchange(url=url, status=status, headers=redacted, http_version=http_version,
                            body=body_bytes, body_truncated=truncated, content_type=ct,
                            evidence_id=ev)


def collect_tls(guard: ScopeGuard, host: str, port: int, timeout: float,
                sink: EvidenceSink) -> tuple[dict[str, Any], str]:
    """Handshake metadata (protocol, cipher, ALPN, certificate summary). Never sends HTTP."""
    guard.require(f"https://{host}:{port}/", Intrusiveness.safe)
    info: dict[str, Any] = {"host": host, "port": port}
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock, \
                ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert() or {}
            info.update({
                "version": tls.version(),
                "cipher": (tls.cipher() or (None,))[0],
                "alpn": tls.selected_alpn_protocol(),
                "subject": _name(cert.get("subject")),
                "issuer": _name(cert.get("issuer")),
                "san": [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:50],
                "not_before": _cert_time(cert.get("notBefore")),
                "not_after": _cert_time(cert.get("notAfter")),
                "peer_address": tls.getpeername()[0],
            })
    except ssl.SSLCertVerificationError as exc:
        info.update({"error": exc.verify_message or str(exc), "verify_failed": True})
    except (OSError, ssl.SSLError) as exc:
        info.update({"error": f"{type(exc).__name__}: {exc}", "verify_failed": False})
    ev = sink(json.dumps(info, indent=2).encode(), "application/json", "tls_handshake",
              f"TLS handshake metadata {host}:{port}")
    return info, ev


def _name(rdns: Any) -> str | None:
    if not rdns:
        return None
    return ", ".join(f"{k}={v}" for rdn in rdns for k, v in rdn)


def _cert_time(value: str | None) -> str | None:
    if not value:
        return None
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(value), UTC).isoformat()


def same_origin(a: str, b: str) -> bool:
    pa, pb = urlsplit(a), urlsplit(b)
    return (pa.scheme, pa.hostname, pa.port) == (pb.scheme, pb.hostname, pb.port)
