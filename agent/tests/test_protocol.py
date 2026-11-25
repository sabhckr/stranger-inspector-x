from __future__ import annotations

import asyncio
import base64
import datetime as dt
import hashlib
import importlib.util
import json
import ssl
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from websockets.asyncio.server import serve

from six_agent.client import PinMismatch, open_channel
from six_agent.protocol import BadEnrollmentString, auth_message, parse_enrollment_string

BACKEND = Path(__file__).parents[2] / "backend" / "src" / "strangerx" / "agents" / "protocol.py"


def test_auth_message_identical_to_controller():
    if not BACKEND.exists():
        pytest.skip("controller source not present")
    spec = importlib.util.spec_from_file_location("ctrl_protocol", BACKEND)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for args in (("enroll", "bm9uY2U=", "", "AB" * 32), ("auth", "eA==", "agt_1", "cd" * 32)):
        assert mod.auth_message(*args) == auth_message(*args)
    assert mod.PROTOCOL_VERSION == 1 and mod.MAX_MESSAGE_BYTES == 1_000_000


def _es(d):
    return "SIX1-" + base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")


def test_enrollment_string_parsing():
    fp = "ab" * 32
    assert parse_enrollment_string(_es({"u": "wss://10.0.0.2:8743/agent/v1/ws", "f": fp, "c": "AAAA-BBBB"})) == \
        ("wss://10.0.0.2:8743/agent/v1/ws", fp, "AAAA-BBBB")
    for bad in ("nope", "SIX1-%%%", _es({"u": "ws://x/agent", "f": fp, "c": "A"}),
                _es({"u": "wss://x/agent", "f": "short", "c": "A"})):
        with pytest.raises(BadEnrollmentString):
            parse_enrollment_string(bad)


def _cert(tmp: Path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - dt.timedelta(minutes=1))
            .not_valid_after(now + dt.timedelta(days=1)).sign(key, hashes.SHA256()))
    (tmp / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                  serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def test_certificate_pinning_over_real_tls(tmp_path):
    fp = _cert(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    received = []

    async def handler(ws):
        async for m in ws:
            received.append(m)

    async def main():
        async with serve(handler, "127.0.0.1", 0, ssl=ctx) as server:
            port = server.sockets[0].getsockname()[1]
            url = f"wss://127.0.0.1:{port}/agent/v1/ws"
            with pytest.raises(PinMismatch):
                await open_channel(url, "00" * 32)
            ws = await open_channel(url, fp)
            await ws.send("hi")
            await ws.close()
            await asyncio.sleep(0.05)

    asyncio.run(main())
    assert received == ["hi"]  # nothing was sent over the mismatched connection
