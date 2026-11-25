"""Command line entry point: ``strangerx serve | openapi | migrate``."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="strangerx")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sv = sub.add_parser("serve", help="run the controller API on 127.0.0.1 (+ the TLS agent gateway)")
    sv.add_argument("--agent-host", help="agent gateway bind address (default 127.0.0.1; use "
                    "0.0.0.0 or a LAN address so other devices can pair)")
    sv.add_argument("--agent-port", type=int, help="agent gateway port (default 8743)")
    sv.add_argument("--no-agent-gateway", action="store_true", help="do not start the gateway")
    o = sub.add_parser("openapi", help="write the OpenAPI document")
    o.add_argument("--out", type=Path, default=Path("../docs/openapi.json"))
    sub.add_parser("migrate", help="apply database migrations")
    args = parser.parse_args(argv)

    from strangerx.core.settings import get_settings
    settings = get_settings()
    if args.cmd == "serve":
        if settings.bind_host not in ("127.0.0.1", "::1", "localhost"):
            raise SystemExit("refusing to bind the controller to a non-loopback address; "
                             "remote agents connect through the agent gateway (--agent-host)")
        if args.agent_host:
            settings.agent_gateway_host = args.agent_host
        if args.agent_port:
            settings.agent_gateway_port = args.agent_port
        if args.no_agent_gateway:
            settings.agent_gateway_enabled = False
        from strangerx.server import serve
        serve(settings)
    elif args.cmd == "openapi":
        from strangerx.api.app import create_app
        args.out.write_text(json.dumps(create_app(settings).openapi(), indent=2))
        print(f"wrote {args.out}")
    elif args.cmd == "migrate":
        from strangerx.db.session import Database
        settings.data_dir.mkdir(parents=True, exist_ok=True)
        Database(settings.resolved_database_url).migrate()
        print("database is at head")


if __name__ == "__main__":
    main()
