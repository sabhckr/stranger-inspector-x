"""Real sockets: the HTTP collector against a local server, proving scope checks on live hops."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from strangerx.collectors.http import HttpCollector
from strangerx.core.errors import ScopeViolation
from strangerx.core.scope import Intrusiveness, ScopeGuard, ScopeRule
from strangerx.core.settings import Settings

HITS: list[str] = []


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        HITS.append(self.path)
        if self.path == "/hop":
            self.send_response(302)
            self.send_header("Location", "http://localhost:1/elsewhere")
            self.end_headers()
            return
        if self.path == "/big":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"x" * 300_000)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "sid=topsecret; HttpOnly")
        self.end_headers()
        self.wfile.write(b"<html>ok</html>")

    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def collector(sink_store):
    guard = ScopeGuard([ScopeRule("a", ("127.0.0.1",), "lab", Intrusiveness.safe)])
    settings = Settings(http_max_body_bytes=100_000)

    def sink(data, mt, kind, desc):
        sink_store.append(data)
        return f"ev{len(sink_store)}"
    return HttpCollector(guard, settings, sink)


def test_live_fetch_redacts_cookie(server):
    stored: list[bytes] = []
    with collector(stored) as c:
        res = c.fetch(server + "/")
    assert res.final and res.final.status == 200
    assert all(b"topsecret" not in s for s in stored)
    assert "topsecret" not in str(res.final.headers)


def test_live_redirect_to_unauthorized_host_not_followed(server):
    stored: list[bytes] = []
    HITS.clear()
    with collector(stored) as c:
        res = c.fetch(server + "/hop")
    assert res.blocked_redirect == "http://localhost:1/elsewhere"
    assert HITS == ["/hop"]


def test_live_body_cap(server):
    with collector([]) as c:
        res = c.fetch(server + "/big")
    assert res.final.body_truncated and len(res.final.body) == 100_000


def test_initial_out_of_scope_url_raises_before_any_io():
    with collector([]) as c, pytest.raises(ScopeViolation):
        c.fetch("http://localhost:9/")
