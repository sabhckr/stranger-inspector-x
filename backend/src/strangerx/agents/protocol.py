"""Wire protocol shared with ``six_agent`` (kept byte-identical in agent/six_agent/protocol.py).

Transport: WebSocket over TLS. The agent pins the SHA-256 of the controller's certificate.

1. controller → ``{"type": "hello", "protocol": 1, "nonce": <b64>}``
2. agent → ``{"type": "enroll", code, public_key, device, capabilities, consent, signature}``
   or ``{"type": "auth", agent_id, device, capabilities, signature}``
   where ``signature = Ed25519(auth_message(purpose, nonce, agent_id, cert_fingerprint))``.
   Binding the certificate fingerprint means a relayed (MITM) signature does not verify.
3. controller → ``{"type": "welcome", ...}`` or ``{"type": "error", code, message}`` + close.
4. controller → ``{"type": "task", id, op, params}``; agent → ``{"type": "result", id, ok,
   data | error}``. Either side may send ``ping``/``pong``.
"""

from __future__ import annotations

import base64
import hashlib

PROTOCOL_VERSION = 1
MAX_MESSAGE_BYTES = 1_000_000


def auth_message(purpose: str, nonce_b64: str, agent_id: str, cert_fingerprint: str) -> bytes:
    if purpose not in ("enroll", "auth"):
        raise ValueError("purpose must be enroll or auth")
    return f"six-agent-v1|{purpose}|{nonce_b64}|{agent_id}|{cert_fingerprint.lower()}".encode()


def key_fingerprint(public_key_b64: str) -> str:
    return hashlib.sha256(base64.b64decode(public_key_b64)).hexdigest()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()
