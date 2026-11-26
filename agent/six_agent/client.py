"""Controller connection: TLS with a pinned certificate, Ed25519 challenge auth, task loop."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import platform
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from websockets.asyncio.client import ClientConnection, connect
from websockets.exceptions import ConnectionClosed, InvalidHandshake, InvalidURI

from six_agent import __version__, activity
from six_agent.config import Config
from six_agent.ops import run as run_op
from six_agent.ops.netutil import OpError
from six_agent.protocol import MAX_MESSAGE_BYTES, auth_message

OP_TIMEOUT = 45.0
CHUNK_BYTES = 256 * 1024  # raw bytes per chunk message (well under the 1 MB message limit)


def op_timeout(op: str, params: dict[str, Any]) -> float:
    if op == "capture.packets":
        return float(params.get("duration_s", 30)) + 45.0
    return OP_TIMEOUT
IDLE_TIMEOUT = 75.0
PING_EVERY = 25.0
# Exit codes for `six-agent run`
EXIT_REVOKED, EXIT_PIN_MISMATCH, EXIT_SUPERSEDED = 3, 4, 5


class PinMismatch(Exception):
    pass


class Refused(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code, self.message = code, message


def device_info() -> dict[str, Any]:
    from six_agent.ops.system import system_info

    info = system_info({}, {})
    return {"hostname": socket.gethostname(), "platform": platform.system().lower(),
            "os_version": f"{info['os']} {info['os_version']}", "agent_version": __version__}


def _tls_context() -> ssl.SSLContext:
    # CA validation is replaced by certificate pinning (checked right after the handshake,
    # before anything is sent). Hostname checks do not apply to a pinned self-signed cert.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


async def open_channel(url: str, fingerprint: str) -> ClientConnection:
    ws = await connect(url, ssl=_tls_context(), max_size=MAX_MESSAGE_BYTES, open_timeout=10,
                       ping_interval=None, user_agent_header=f"six-agent/{__version__}")
    sslobj = ws.transport.get_extra_info("ssl_object")
    der = sslobj.getpeercert(binary_form=True) if sslobj else None
    got = hashlib.sha256(der).hexdigest() if der else ""
    if got != fingerprint.lower():
        await ws.close()
        raise PinMismatch(f"controller certificate {got[:16]}… does not match the pinned "
                          f"{fingerprint[:16]}… — refusing to talk to it")
    return ws


async def _recv(ws: ClientConnection, timeout: float) -> dict[str, Any]:
    msg = json.loads(await asyncio.wait_for(ws.recv(), timeout))
    if not isinstance(msg, dict):
        raise ValueError("bad message")
    return msg


def _sign(key: Ed25519PrivateKey, purpose: str, nonce: str, agent_id: str, fp: str) -> str:
    return base64.b64encode(key.sign(auth_message(purpose, nonce, agent_id, fp))).decode()


async def enroll(url: str, fp: str, code: str, key: Ed25519PrivateKey, public_key: str,
                 capabilities: list[str], consent: dict[str, Any]) -> dict[str, Any]:
    ws = await open_channel(url, fp)
    try:
        hello = await _recv(ws, 15)
        await ws.send(json.dumps({
            "type": "enroll", "code": code, "public_key": public_key,
            "signature": _sign(key, "enroll", hello["nonce"], "", fp),
            "device": device_info(), "capabilities": capabilities, "consent": consent}))
        msg = await _recv(ws, 15)
        if msg.get("type") != "welcome":
            raise Refused(str(msg.get("code", "error")), str(msg.get("message", "")))
        return msg
    finally:
        await ws.close()


@dataclass
class Agent:
    cfg: Config
    key: Ed25519PrivateKey
    observed_ip: str | None = None

    async def _authenticate(self, ws: ClientConnection) -> dict[str, Any]:
        hello = await _recv(ws, 15)
        await ws.send(json.dumps({
            "type": "auth", "agent_id": self.cfg.agent_id,
            "signature": _sign(self.key, "auth", hello["nonce"], self.cfg.agent_id or "",
                               self.cfg.fingerprint),
            "device": device_info(), "capabilities": self.cfg.capabilities}))
        msg = await _recv(ws, 15)
        if msg.get("type") != "welcome":
            raise Refused(str(msg.get("code", "error")), str(msg.get("message", "")))
        return msg

    async def _task(self, ws: ClientConnection, msg: dict[str, Any], sem: asyncio.Semaphore) -> None:
        op, params, job = str(msg.get("op")), msg.get("params") or {}, str(msg.get("id"))
        ctx = {"observed_ip": (msg.get("context") or {}).get("observed_ip") or self.observed_ip,
               "approved_ip_echo": self.cfg.approved_ip_echo, "approved_stun": self.cfg.approved_stun}
        async with sem:
            activity.say(f"▶ controller requested {op} {json.dumps(params) if params else ''}".rstrip())
            t0 = time.perf_counter()
            try:
                data = await asyncio.wait_for(
                    asyncio.to_thread(run_op, op, params, self.cfg.capabilities, ctx),
                    op_timeout(op, params))
                blob = data.pop("_blob", None)
                if blob is not None:
                    data["file"] = await self._send_blob(ws, job, blob)
                reply: dict[str, Any] = {"type": "result", "id": job, "ok": True, "data": data}
                outcome = "ok" if blob is None else f"ok, sent {len(blob)} bytes"
            except OpError as e:
                reply = {"type": "result", "id": job, "ok": False,
                         "error": {"code": e.code, "message": e.message}}
                outcome = f"refused/failed: {e.code}"
            except TimeoutError:
                reply = {"type": "result", "id": job, "ok": False,
                         "error": {"code": "timeout",
                                   "message": f"{op} took longer than {op_timeout(op, params)}s"}}
                outcome = "timeout"
            except Exception as e:  # report the failure, keep running
                reply = {"type": "result", "id": job, "ok": False,
                         "error": {"code": "error", "message": f"{type(e).__name__}: {e}"[:500]}}
                outcome = "error"
            ms = (time.perf_counter() - t0) * 1000
            activity.say(f"  {op} → {outcome} ({ms:.0f} ms)")
            activity.record(op, params, outcome, "controller", ms)
            with contextlib.suppress(ConnectionClosed):
                await ws.send(json.dumps(reply, default=str))

    async def _send_blob(self, ws: ClientConnection, job: str, blob: bytes) -> dict[str, Any]:
        """Stream a file (a capture) as ordered chunks before the result that references it."""
        n = max(1, -(-len(blob) // CHUNK_BYTES))
        for i in range(n):
            part = blob[i * CHUNK_BYTES:(i + 1) * CHUNK_BYTES]
            await ws.send(json.dumps({"type": "chunk", "id": job, "seq": i, "last": i == n - 1,
                                      "data": base64.b64encode(part).decode()}))
        return {"sha256": hashlib.sha256(blob).hexdigest(), "size": len(blob), "chunks": n}

    async def _session(self, ws: ClientConnection) -> int | None:
        sem = asyncio.Semaphore(2)
        tasks: set[asyncio.Task[None]] = set()

        async def pinger() -> None:
            while True:
                await asyncio.sleep(PING_EVERY)
                await ws.send(json.dumps({"type": "ping"}))

        ping = asyncio.create_task(pinger())
        try:
            while True:
                msg = await _recv(ws, IDLE_TIMEOUT)
                t = msg.get("type")
                if t == "task":
                    task = asyncio.create_task(self._task(ws, msg, sem))
                    tasks.add(task)
                    task.add_done_callback(tasks.discard)
                elif t == "ping":
                    await ws.send(json.dumps({"type": "pong"}))
                elif t == "error":
                    code = str(msg.get("code"))
                    activity.say(f"controller: {code} — {msg.get('message')}")
                    if code in ("revoked", "replaced"):
                        return EXIT_REVOKED
                    if code == "superseded":
                        return EXIT_SUPERSEDED
        finally:
            ping.cancel()
            for task in tasks:
                task.cancel()

    async def run_forever(self) -> int:
        backoff = 1.0
        while True:
            try:
                ws = await open_channel(self.cfg.controller_url, self.cfg.fingerprint)
                try:
                    welcome = await self._authenticate(ws)
                    self.observed_ip = welcome.get("observed_ip")
                    activity.say(f"connected to {self.cfg.controller_url} as {self.cfg.agent_id}; "
                                 f"enabled operations: {', '.join(self.cfg.capabilities) or 'none'}")
                    backoff = 1.0
                    code = await self._session(ws)
                    if code is not None:
                        return code
                finally:
                    await ws.close()
            except PinMismatch as e:
                activity.say(f"SECURITY: {e}")
                return EXIT_PIN_MISMATCH
            except Refused as e:
                activity.say(f"controller refused this agent: {e.message}")
                if e.code in ("revoked", "unknown_agent"):
                    return EXIT_REVOKED
            except (OSError, ConnectionClosed, InvalidHandshake, InvalidURI, TimeoutError,
                    ValueError) as e:
                activity.say(f"disconnected ({type(e).__name__}: {e}); retrying in {backoff:.0f}s")
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 60.0)
