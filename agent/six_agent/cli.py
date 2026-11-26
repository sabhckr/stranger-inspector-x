"""``six-agent`` — enroll | run | status | ops | run-op | config | unpair."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import UTC, datetime
from typing import Any

from six_agent import __version__, activity
from six_agent.config import (
    Config,
    ConfigError,
    forget,
    home,
    load_config,
    load_key,
    new_key,
    public_key_b64,
    save_config,
    save_key,
)
from six_agent.ops import OPS, OPT_IN
from six_agent.ops import run as run_op
from six_agent.ops.netutil import OpError
from six_agent.protocol import BadEnrollmentString, key_fingerprint, parse_enrollment_string

CONSENT_PHRASE = "I consent"


def consent_statement(url: str, ops: list[str], echo: list[str], stun: list[str]) -> str:
    return (f"I own or administer this device and allow the Stranger Inspector X controller at {url} "
            f"to run these diagnostics on it when requested: {', '.join(ops) or 'none'}. "
            f"Approved third-party IP-echo services: {', '.join(echo) or 'none'}. "
            f"Approved STUN servers: {', '.join(stun) or 'none'}. I can disable operations or "
            "unpair at any time with six-agent.")


def _print_ops(enabled: list[str] | None = None) -> None:
    for op in OPS.values():
        mark = "" if enabled is None else ("[on]  " if op.name in enabled else "[off] ")
        print(f"  {mark}{op.name:<15} {op.summary}")
        if op.traffic != "none":
            print(f"  {'':<{len(mark)}}{'':<15} network: {op.traffic}")


def cmd_enroll(a: argparse.Namespace) -> int:
    try:
        url, fp, code = parse_enrollment_string(a.enrollment)
    except BadEnrollmentString as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    caps = sorted(set(OPS) - OPT_IN) if not a.only else [c.strip() for c in a.only.split(",") if c.strip()]
    caps = [c for c in caps if c not in (a.disable or [])]
    unknown = [c for c in caps if c not in OPS]
    if unknown:
        print(f"error: unknown operation(s): {', '.join(unknown)}", file=sys.stderr)
        return 2
    echo, stun = a.approve_ip_echo or [], a.approve_stun or []
    if any(not u.startswith("https://") for u in echo):
        print("error: IP-echo services must be https:// URLs", file=sys.stderr)
        return 2
    statement = consent_statement(url, caps, echo, stun)
    print(f"Pairing this device with the controller at {url}")
    print(f"Controller certificate (pinned): {fp}")
    print("Operations that will be enabled:")
    _print_ops(caps)
    print("\nNo remote shell, no arbitrary commands, no browsing data. Packet capture "
          "(capture.packets) stays off unless you enable it.")
    print(f"\nConsent statement:\n  {statement}\n")
    if not a.consent:
        if not sys.stdin.isatty():
            print("error: run interactively, or pass --consent after reading the statement above",
                  file=sys.stderr)
            return 2
        if input(f'Type "{CONSENT_PHRASE}" to continue: ').strip() != CONSENT_PHRASE:
            print("Not paired.")
            return 1
    key = new_key()
    pub = public_key_b64(key)
    consent = {"accepted": True, "statement": statement,
               "accepted_at": datetime.now(UTC).isoformat(timespec="seconds")}
    from six_agent.client import PinMismatch, Refused, enroll

    try:
        welcome = asyncio.run(enroll(url, fp, code, key, pub, caps, consent))
    except PinMismatch as e:
        print(f"SECURITY: {e}", file=sys.stderr)
        return 4
    except Refused as e:
        print(f"enrollment refused: {e.message} ({e.code})", file=sys.stderr)
        return 3
    except OSError as e:
        print(f"cannot reach the controller at {url}: {e}", file=sys.stderr)
        return 3
    save_key(key)
    save_config(Config(controller_url=url, fingerprint=fp, capabilities=caps,
                       agent_id=welcome["agent_id"], endpoint_id=welcome.get("endpoint_id"),
                       approved_ip_echo=echo, approved_stun=stun, consent=consent))
    print(f"Paired as {welcome['agent_id']} (device key fingerprint {key_fingerprint(pub)[:16]}…).")
    print(f"State saved in {home()} (0600). Start it with: six-agent run")
    return 0


def cmd_run(_a: argparse.Namespace) -> int:
    from six_agent.client import EXIT_PIN_MISMATCH, EXIT_REVOKED, EXIT_SUPERSEDED, Agent

    cfg, key = load_config(), load_key()
    activity.say(f"six-agent {__version__} running — every operation the controller requests is "
                 "shown here and logged to activity.log. Ctrl-C stops it.")
    try:
        code = asyncio.run(Agent(cfg, key).run_forever())
    except KeyboardInterrupt:
        activity.say("stopped by the device owner")
        return 0
    msg = {EXIT_REVOKED: "this agent was revoked or replaced on the controller; enroll again "
                         "to re-pair", EXIT_PIN_MISMATCH: "certificate pin mismatch",
           EXIT_SUPERSEDED: "another instance of this agent connected"}.get(code)
    if msg:
        activity.say(f"exiting: {msg}")
    return code


def cmd_status(_a: argparse.Namespace) -> int:
    cfg = load_config()
    print(f"home:          {home()}")
    print(f"controller:    {cfg.controller_url}")
    print(f"pinned cert:   {cfg.fingerprint}")
    print(f"agent id:      {cfg.agent_id}")
    print(f"consented at:  {cfg.consent.get('accepted_at')}")
    print(f"IP-echo:       {', '.join(cfg.approved_ip_echo) or 'none approved'}")
    print(f"STUN servers:  {', '.join(cfg.approved_stun) or 'none approved'}")
    print("operations:")
    _print_ops(cfg.capabilities)
    recent = activity.tail(10)
    if recent:
        print("recent activity:")
        for r in recent:
            print(f"  {r['ts']}  {r['op']:<15} {r['outcome']}")
    return 0


def cmd_run_op(a: argparse.Namespace) -> int:
    """Run an operation locally and print exactly what would be sent. Nothing leaves the device
    except the operation's own documented traffic."""
    params: dict[str, Any] = {}
    for kv in a.param or []:
        k, _, v = kv.partition("=")
        params[k] = int(v) if v.isdigit() else ([x for x in v.split(",") if x] if k == "hosts" else v)
    try:
        cfg = load_config()
        caps, ctx = cfg.capabilities, {"approved_ip_echo": cfg.approved_ip_echo,
                                       "approved_stun": cfg.approved_stun}
    except ConfigError:
        caps, ctx = sorted(OPS), {}
    try:
        print(json.dumps(run_op(a.op, params, caps, ctx), indent=2, default=str))
    except OpError as e:
        print(f"{e.code}: {e.message}", file=sys.stderr)
        return 1
    return 0


def cmd_config(a: argparse.Namespace) -> int:
    cfg = load_config()
    for op in a.enable or []:
        if op not in OPS:
            print(f"error: unknown operation {op}", file=sys.stderr)
            return 2
        cfg.capabilities = sorted({*cfg.capabilities, op})
    cfg.capabilities = [c for c in cfg.capabilities if c not in (a.disable or [])]
    for u in a.approve_ip_echo or []:
        if not u.startswith("https://"):
            print("error: IP-echo services must be https://", file=sys.stderr)
            return 2
        cfg.approved_ip_echo = sorted({*cfg.approved_ip_echo, u})
    cfg.approved_ip_echo = [u for u in cfg.approved_ip_echo if u not in (a.revoke_ip_echo or [])]
    for s in a.approve_stun or []:
        cfg.approved_stun = sorted({*cfg.approved_stun, s})
    cfg.approved_stun = [s for s in cfg.approved_stun if s not in (a.revoke_stun or [])]
    save_config(cfg)
    print("saved; changes apply the next time the agent connects (restart `six-agent run`).")
    return cmd_status(a)


def cmd_unpair(a: argparse.Namespace) -> int:
    if not a.yes and input("Delete this device's key and pairing? [y/N] ").strip().lower() != "y":
        return 1
    for p in forget():
        print(f"removed {p}")
    print("Unpaired. Also revoke the agent in the dashboard (Devices) so the controller forgets it.")
    return 0


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="six-agent", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enroll", help="pair this device using the dashboard's enrollment string")
    e.add_argument("enrollment")
    e.add_argument("--only", help="comma-separated operations to enable (default: all)")
    e.add_argument("--disable", action="append", help="operation to leave disabled (repeatable)")
    e.add_argument("--approve-ip-echo", action="append", metavar="URL",
                   help="https IP-echo service this device may query (repeatable)")
    e.add_argument("--approve-stun", action="append", metavar="HOST:PORT",
                   help="STUN server this device may query (repeatable)")
    e.add_argument("--consent", action="store_true",
                   help="non-interactive: I have read the consent statement and accept it")
    e.set_defaults(fn=cmd_enroll)
    sub.add_parser("run", help="connect and serve requests (foreground)").set_defaults(fn=cmd_run)
    st = sub.add_parser("status", help="show pairing, enabled operations, recent activity")
    st.set_defaults(fn=cmd_status)
    sub.add_parser("ops", help="list every operation this agent can perform").set_defaults(
        fn=lambda _a: (_print_ops(), 0)[1])
    r = sub.add_parser("run-op", help="run one operation locally and print its result")
    r.add_argument("op")
    r.add_argument("--param", action="append", metavar="KEY=VALUE")
    r.set_defaults(fn=cmd_run_op)
    c = sub.add_parser("config", help="change enabled operations / approved endpoints")
    for flag in ("--enable", "--disable", "--approve-ip-echo", "--revoke-ip-echo",
                 "--approve-stun", "--revoke-stun"):
        c.add_argument(flag, action="append")
    c.set_defaults(fn=cmd_config)
    u = sub.add_parser("unpair", help="delete the device key and pairing")
    u.add_argument("--yes", action="store_true")
    u.set_defaults(fn=cmd_unpair)
    a = p.parse_args(argv)
    try:
        sys.exit(a.fn(a))
    except ConfigError as err:
        print(f"error: {err}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
