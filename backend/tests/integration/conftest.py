from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from strangerx.api.app import create_app
from strangerx.core.settings import Settings
from strangerx.services import Runtime

HTML = b"""<!doctype html><html><head>
<script type="module" src="/assets/index-abc.js"></script>
<script src="https://www.googletagmanager.com/gtm.js"></script>
</head><body><img src="http://img.example.test/x.png"></body></html>"""
JS = b"console.log('app');\n//# sourceMappingURL=index-abc.js.map\n"
MAP = b'{"version":3,"sources":["src/App.tsx","src/socket.ts"],"mappings":"AAAA"}'


def target_handler(request: httpx.Request) -> httpx.Response:
    """A deliberately weak fake target, so every rule path is exercised deterministically."""
    url = str(request.url)
    if request.url.scheme == "http" and request.url.host == "app.example.test":
        return httpx.Response(302, headers={"location": "https://app.example.test/"})
    if url == "https://app.example.test/start":
        return httpx.Response(302, headers={"location": "https://evil.example.net/steal"})
    if url == "https://app.example.test/":
        headers = [("content-type", "text/html"), ("server", "nginx/1.25.3"),
                   ("set-cookie", "connect.sid=s%3Asecretvalue123; Path=/"),
                   ("set-cookie", "theme=dark; Secure; SameSite=Lax")]
        origin = request.headers.get("origin")
        if origin:
            headers += [("access-control-allow-origin", origin),
                        ("access-control-allow-credentials", "true")]
        return httpx.Response(200, headers=headers, content=HTML)
    if url == "https://app.example.test/assets/index-abc.js":
        return httpx.Response(200, headers={"content-type": "text/javascript"}, content=JS)
    if url == "https://app.example.test/assets/index-abc.js.map":
        return httpx.Response(200, headers={"content-type": "application/json"}, content=MAP)
    return httpx.Response(404)


def fake_tls(guard, host, port, timeout, sink):
    guard.require(f"https://{host}:{port}/")
    info = {"host": host, "port": port, "version": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256",
            "alpn": "h2", "not_after": "2027-01-01T00:00:00+00:00"}
    return info, sink(b'{"fixture": true}', "application/json", "tls_handshake", "fixture")


@pytest.fixture
def runtime(tmp_path: Path) -> Runtime:
    settings = Settings(data_dir=tmp_path / "data")
    return Runtime.create(settings, transport=httpx.MockTransport(target_handler), tls_fn=fake_tls)


@pytest.fixture
def client(runtime: Runtime):
    app = create_app(runtime.settings, runtime)
    with TestClient(app, headers={"x-six-client": "1"}) as c:
        yield c


@pytest.fixture
def project(client):
    p = client.post("/api/projects", json={"name": "StrangerTalk", "description": "own deployment"})
    assert p.status_code == 201, p.text
    return p.json()


def authorize(client, project_id, **kw):
    body = {"host_patterns": ["app.example.test"], "schemes": ["https", "http"],
            "environment": "production", "max_intrusiveness": "safe",
            "authorized_by": "owner", "statement": "I own and operate this deployment."}
    body.update(kw)
    r = client.post(f"/api/projects/{project_id}/authorizations", json=body)
    assert r.status_code == 201, r.text
    return r.json()
