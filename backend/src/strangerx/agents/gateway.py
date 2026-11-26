"""The agent gateway: a separate ASGI app served over TLS that exposes only the agent channel.

It is the only part of the controller that may listen on a non-loopback address. It serves no
dashboard API, no static files and no browser-usable endpoints (requests carrying an Origin
header are refused).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
from typing import Any

from anyio import to_thread
from fastapi import FastAPI, WebSocket, WebSocketDisconnect

from strangerx import __version__
from strangerx.agents.hub import CLOSE, AgentAuthError, AgentHub, Conn
from strangerx.agents.protocol import MAX_MESSAGE_BYTES, PROTOCOL_VERSION, b64

AUTH_TIMEOUT = 15.0
IDLE_TIMEOUT = 75.0
PING_EVERY = 20.0
TOUCH_EVERY = 30.0


class _TooBig(Exception):
    pass


async def _recv(ws: WebSocket, timeout: float) -> dict[str, Any]:
    text = await asyncio.wait_for(ws.receive_text(), timeout)
    if len(text) > MAX_MESSAGE_BYTES:
        raise _TooBig
    msg = json.loads(text)
    if not isinstance(msg, dict):
        raise ValueError("message must be an object")
    return msg


def create_gateway_app(hub: AgentHub) -> FastAPI:
    app = FastAPI(title="Stranger Inspector X — agent gateway", docs_url=None, redoc_url=None,
                  openapi_url=None)

    @app.get("/agent/v1/health")
    def health() -> dict[str, Any]:
        return {"ok": True, "protocol": PROTOCOL_VERSION}

    @app.websocket("/agent/v1/ws")
    async def agent_ws(ws: WebSocket) -> None:
        if ws.headers.get("origin"):  # browsers always send Origin; agents never do
            await ws.close(code=1008)
            return
        await ws.accept()
        ip = ws.client.host if ws.client else None
        nonce = b64(os.urandom(32))
        await ws.send_json({"type": "hello", "protocol": PROTOCOL_VERSION, "nonce": nonce,
                            "controller_version": __version__})
        try:
            first = await _recv(ws, AUTH_TIMEOUT)
            kind = first.get("type")
            if kind == "enroll":
                agent = await to_thread.run_sync(hub.enroll, first, nonce, ip)
            elif kind == "auth":
                agent = await to_thread.run_sync(hub.authenticate, first, nonce, ip)
            else:
                raise AgentAuthError("protocol", "expected enroll or auth")
        except AgentAuthError as e:
            await ws.send_json({"type": "error", "code": e.code, "message": e.message})
            await ws.close(code=1008)
            return
        except (TimeoutError, ValueError, _TooBig, WebSocketDisconnect):
            await _safe_close(ws, 1008)
            return

        conn = Conn(agent.id, agent.endpoint_id, agent.project_id, ip, asyncio.get_running_loop())
        hub.register(conn)
        await ws.send_json({"type": "welcome", "agent_id": agent.id,
                            "endpoint_id": agent.endpoint_id, "observed_ip": ip,
                            "capabilities": agent.capabilities})
        await to_thread.run_sync(hub.on_connected, conn)

        async def sender() -> None:
            while True:
                msg = await conn.queue.get()
                if msg is CLOSE:
                    await _safe_close(ws, 4001)
                    return
                await ws.send_json(msg)

        async def pinger() -> None:
            while True:
                await asyncio.sleep(PING_EVERY)
                conn.send({"type": "ping"})

        tasks = [asyncio.create_task(sender()), asyncio.create_task(pinger())]
        reason = "closed"
        last_touch = 0.0
        loop = asyncio.get_running_loop()
        try:
            while True:
                msg = await _recv(ws, IDLE_TIMEOUT)
                t = msg.get("type")
                if t == "result":
                    await to_thread.run_sync(hub.handle_result, conn, msg)
                elif t == "chunk":
                    await to_thread.run_sync(hub.handle_chunk, conn, msg)
                elif t == "ping":
                    conn.send({"type": "pong"})
                if loop.time() - last_touch > TOUCH_EVERY:
                    last_touch = loop.time()
                    await to_thread.run_sync(hub.touch, conn.agent_id)
        except WebSocketDisconnect:
            reason = "agent closed the connection"
        except TimeoutError:
            reason = "no heartbeat"
        except (_TooBig, ValueError):
            reason = "protocol error"
        except RuntimeError:  # socket closed by the sender (revoked / superseded)
            reason = "closed by controller"
        finally:
            for task in tasks:
                task.cancel()
            if hub.unregister(conn):
                await to_thread.run_sync(hub.on_disconnected, conn, reason)
            await _safe_close(ws, 1000)

    return app


async def _safe_close(ws: WebSocket, code: int) -> None:
    with contextlib.suppress(Exception):  # already closed
        await ws.close(code=code)
