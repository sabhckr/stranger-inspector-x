"""Secret redaction.

SIX analyses *attributes* of cookies and credentials, never their values.
Anything that is persisted (evidence, events, audit details) passes through
these helpers first.
"""

from __future__ import annotations

import re
from typing import Any

SENSITIVE_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key",
    "x-auth-token", "x-csrf-token", "x-xsrf-token",
}
_SENSITIVE_KEY = re.compile(
    r"(pass(word)?|secret|token|api[-_]?key|session|sid|auth|credential|csrf|xsrf|ufrag|pwd)",
    re.IGNORECASE,
)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")


def redact_text(text: str) -> str:
    text = _JWT.sub("[REDACTED:jwt]", text)
    return _BEARER.sub(lambda m: f"{m.group(1)} [REDACTED]", text)


def redact_set_cookie(value: str) -> str:
    """Keep the cookie name and attributes, replace the value with its length."""
    first, _, rest = value.partition(";")
    name, eq, val = first.partition("=")
    if not eq:
        return value
    redacted = f"{name.strip()}=[REDACTED:len={len(val.strip())}]"
    return redacted + (";" + rest if rest else "")


def redact_cookie_header(value: str) -> str:
    parts = []
    for pair in value.split(";"):
        name, eq, val = pair.strip().partition("=")
        parts.append(f"{name}=[REDACTED:len={len(val)}]" if eq else name)
    return "; ".join(parts)


def redact_header(name: str, value: str) -> str:
    low = name.lower()
    if low == "set-cookie":
        return redact_set_cookie(value)
    if low == "cookie":
        return redact_cookie_header(value)
    if low in SENSITIVE_HEADERS:
        return f"[REDACTED:len={len(value)}]"
    return redact_text(value)


def redact_mapping(data: Any) -> Any:
    if isinstance(data, dict):
        out = {}
        for k, v in data.items():
            if isinstance(v, str) and _SENSITIVE_KEY.search(str(k)):
                out[k] = f"[REDACTED:len={len(v)}]"
            else:
                out[k] = redact_mapping(v)
        return out
    if isinstance(data, list):
        return [redact_mapping(v) for v in data]
    if isinstance(data, str):
        return redact_text(data)
    return data
