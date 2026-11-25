"""Wire-protocol helpers. Must stay byte-identical to strangerx/agents/protocol.py (tested)."""

from __future__ import annotations

import base64
import hashlib
import json

PROTOCOL_VERSION = 1
MAX_MESSAGE_BYTES = 1_000_000


def auth_message(purpose: str, nonce_b64: str, agent_id: str, cert_fingerprint: str) -> bytes:
    if purpose not in ("enroll", "auth"):
        raise ValueError("purpose must be enroll or auth")
    return f"six-agent-v1|{purpose}|{nonce_b64}|{agent_id}|{cert_fingerprint.lower()}".encode()


def key_fingerprint(public_key_b64: str) -> str:
    return hashlib.sha256(base64.b64decode(public_key_b64)).hexdigest()


class BadEnrollmentString(ValueError):
    pass


def parse_enrollment_string(s: str) -> tuple[str, str, str]:
    """``SIX1-<base64url json {u, f, c}>`` → (gateway url, certificate sha256, code)."""
    s = s.strip()
    if not s.startswith("SIX1-"):
        raise BadEnrollmentString("enrollment strings start with SIX1-")
    raw = s[5:] + "=" * (-len(s[5:]) % 4)
    try:
        d = json.loads(base64.urlsafe_b64decode(raw))
        url, fp, code = str(d["u"]), str(d["f"]).lower(), str(d["c"])
    except (ValueError, KeyError, TypeError) as e:
        raise BadEnrollmentString("enrollment string is damaged; copy it again") from e
    if not url.startswith("wss://"):
        raise BadEnrollmentString("the gateway URL must use wss:// (TLS)")
    if len(fp) != 64 or any(c not in "0123456789abcdef" for c in fp):
        raise BadEnrollmentString("certificate fingerprint is not a SHA-256 hex digest")
    return url, fp, code
