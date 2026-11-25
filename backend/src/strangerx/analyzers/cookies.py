"""Set-Cookie attribute analysis. Cookie values are never retained — only their length."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from strangerx.analyzers.base import HttpExchange, Obs

_SESSIONISH = re.compile(
    r"(sess|sid|auth|token|jwt|login|remember|connect\.sid|identity|refresh)", re.IGNORECASE)


@dataclass
class CookieAttrs:
    name: str
    value_length: int
    secure: bool = False
    http_only: bool = False
    same_site: str | None = None
    domain: str | None = None
    path: str | None = None
    max_age: int | None = None
    expires: str | None = None
    partitioned: bool = False
    unknown_attrs: list[str] = field(default_factory=list)

    @property
    def persistent(self) -> bool:
        return self.max_age is not None or self.expires is not None

    @property
    def session_like(self) -> bool:
        return bool(_SESSIONISH.search(self.name))

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "value_length": self.value_length, "secure": self.secure,
            "http_only": self.http_only, "same_site": self.same_site, "domain": self.domain,
            "path": self.path, "max_age": self.max_age, "expires": self.expires,
            "partitioned": self.partitioned, "session_like": self.session_like,
        }


def parse_set_cookie(header: str) -> CookieAttrs | None:
    first, *attrs = header.split(";")
    name, eq, value = first.partition("=")
    if not eq or not name.strip():
        return None
    value = value.strip()
    # Redacted evidence form: name=[REDACTED:len=N]
    m = re.fullmatch(r"\[REDACTED:len=(\d+)\]", value)
    c = CookieAttrs(name=name.strip(), value_length=int(m.group(1)) if m else len(value))
    for raw in attrs:
        key, _, val = raw.strip().partition("=")
        k = key.strip().lower()
        v = val.strip()
        if k == "secure":
            c.secure = True
        elif k == "httponly":
            c.http_only = True
        elif k == "samesite":
            c.same_site = v.lower() or None
        elif k == "domain":
            c.domain = v.lstrip(".").lower() or None
        elif k == "path":
            c.path = v or None
        elif k == "max-age":
            try:
                c.max_age = int(v)
            except ValueError:
                c.unknown_attrs.append(raw.strip())
        elif k == "expires":
            c.expires = v
        elif k == "partitioned":
            c.partitioned = True
        elif k:
            c.unknown_attrs.append(k)
    return c


def analyze_cookies(ex: HttpExchange) -> list[Obs]:
    out: list[Obs] = []
    for raw in ex.header_all("set-cookie"):
        c = parse_set_cookie(raw)
        if c is None:
            out.append(Obs("cookies", "http_security", "cookie.malformed", "info", ex.url,
                           "A Set-Cookie header could not be parsed.",
                           {"header_length": len(raw)}, evidence_ids=_ev(ex)))
            continue
        asset = f"cookie:{c.name}@{ex.url}"
        data = c.to_dict()
        vis = ["local_device", "application_server"]
        if ex.is_https and not c.secure:
            out.append(Obs("cookies", "http_security", "cookie.missing_secure", "missing", asset,
                           f"Cookie '{c.name}' is set over HTTPS without the Secure attribute; "
                           "it would also be sent over plain HTTP.", data, vis, _ev(ex)))
        if c.session_like and not c.http_only:
            out.append(Obs("cookies", "http_security", "cookie.session_missing_httponly", "missing",
                           asset, f"Session-like cookie '{c.name}' lacks HttpOnly and is readable "
                           "by page JavaScript.", data, vis, _ev(ex)))
        if c.same_site == "none" and not c.secure:
            out.append(Obs("cookies", "http_security", "cookie.samesite_none_insecure", "fail",
                           asset, f"Cookie '{c.name}' uses SameSite=None without Secure; modern "
                           "browsers reject it.", data, vis, _ev(ex)))
        elif c.same_site is None and c.session_like:
            out.append(Obs("cookies", "http_security", "cookie.samesite_unset", "weak", asset,
                           f"Session-like cookie '{c.name}' has no SameSite attribute and relies "
                           "on the browser default (Lax in Chromium; differs elsewhere).",
                           data, vis, _ev(ex)))
        if c.name.startswith("__Host-") and (not c.secure or c.domain or c.path != "/"):
            out.append(Obs("cookies", "http_security", "cookie.host_prefix_invalid", "fail", asset,
                           f"Cookie '{c.name}' violates __Host- prefix rules (needs Secure, "
                           "Path=/ and no Domain); browsers will reject it.", data, vis, _ev(ex)))
        if c.name.startswith("__Secure-") and not c.secure:
            out.append(Obs("cookies", "http_security", "cookie.secure_prefix_invalid", "fail",
                           asset, f"Cookie '{c.name}' uses __Secure- without Secure.", data, vis,
                           _ev(ex)))
        if not any(o.asset == asset for o in out):
            out.append(Obs("cookies", "http_security", "cookie.ok", "pass", asset,
                           f"Cookie '{c.name}' attributes look correct for its apparent role.",
                           data, vis, _ev(ex)))
    return out


def _ev(ex: HttpExchange) -> list[str]:
    return [ex.evidence_id] if ex.evidence_id else []
