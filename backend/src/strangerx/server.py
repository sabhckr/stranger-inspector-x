"""Run the loopback dashboard API and (optionally) the TLS agent gateway in one process."""

from __future__ import annotations

import asyncio
import ipaddress
import socket

import uvicorn

from strangerx.api.app import create_app
from strangerx.core.settings import Settings
from strangerx.services import Runtime


def lan_addresses() -> list[str]:
    """Best-effort local addresses used for outbound traffic (no packets are sent)."""
    out: list[str] = []
    for family, probe in ((socket.AF_INET, ("192.0.2.1", 9)), (socket.AF_INET6, ("2001:db8::1", 9))):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.connect(probe)
                addr = sock.getsockname()[0]
                if not ipaddress.ip_address(addr).is_loopback:
                    out.append(addr)
        except OSError:
            continue
    return out


def gateway_urls(settings: Settings) -> list[str]:
    port = settings.agent_gateway_port
    if settings.agent_gateway_public_host:
        hosts = [settings.agent_gateway_public_host]
    elif settings.agent_gateway_host in ("0.0.0.0", "::"):  # noqa: S104 - explicit operator opt-in
        hosts = lan_addresses() or ["127.0.0.1"]
    else:
        hosts = [settings.agent_gateway_host]

    def fmt(h: str) -> str:
        return f"[{h}]" if ":" in h and not h.startswith("[") else h

    return [f"wss://{fmt(h)}:{port}/agent/v1/ws" for h in hosts]


def _port_free(host: str, port: int) -> bool:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as s:
        # Same option uvicorn uses: lingering TIME_WAIT connections don't count, a live
        # listener still does.
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def serve(settings: Settings) -> None:
    for name, host, port, flag in (
            ("controller API", settings.bind_host, settings.bind_port, "SIX_BIND_PORT"),
            ("agent gateway", settings.agent_gateway_host, settings.agent_gateway_port,
             "--agent-port, or --no-agent-gateway")):
        if name == "agent gateway" and not settings.agent_gateway_enabled:
            continue
        if not _port_free(host, port):
            raise SystemExit(f"{name}: {host}:{port} is already in use (another controller?). "
                             f"Choose another port with {flag}.")
    rt = Runtime.create(settings)
    api = uvicorn.Server(uvicorn.Config(create_app(settings, rt), host=settings.bind_host,
                                       port=settings.bind_port, log_level="info"))
    servers = [api]
    if settings.agent_gateway_enabled:
        from strangerx.agents.gateway import create_gateway_app
        tls = rt.agents.tls
        assert tls is not None
        rt.agents.gateway_urls = gateway_urls(settings)
        gw = uvicorn.Server(uvicorn.Config(
            create_gateway_app(rt.agents), host=settings.agent_gateway_host,
            port=settings.agent_gateway_port, ssl_certfile=str(tls.cert_path),
            ssl_keyfile=str(tls.key_path), log_level="info", ws_max_size=1_100_000))
        servers.append(gw)
        print(f"agent gateway: {', '.join(rt.agents.gateway_urls)} "
              f"(certificate sha256 {tls.fingerprint})")
        if settings.agent_gateway_host not in ("127.0.0.1", "::1", "localhost"):
            print("note: the agent gateway listens beyond loopback; it accepts only paired, "
                  "key-authenticated agents and serves nothing else")

    async def main() -> None:
        await asyncio.gather(*(s.serve() for s in servers))

    asyncio.run(main())
