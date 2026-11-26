"""capture.packets — a short, scope-limited packet capture on this device (opt-in).

* Disabled unless the device owner enables it (``six-agent config --enable capture.packets``).
* Records only traffic to/from the in-scope hosts the controller names, resolved on this device;
  the filter is built here from parsed IP addresses (the controller never sends filter text).
* Hard limits: at most 120 s and 20 MB; the agent prints a visible indicator while it runs.
* Uses Wireshark's dumpcap from a fixed set of install locations, with a fixed argument shape.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from six_agent import activity
from six_agent.ops.netutil import OpError

MAX_DURATION_S = 120
MAX_KB = 20_000
MAX_HOSTS = 16
STUN_COOKIE = "0x2112a442"
DUMPCAP_LOCATIONS = ("/opt/homebrew/bin/dumpcap", "/usr/local/bin/dumpcap", "/usr/bin/dumpcap",
                     "/usr/sbin/dumpcap", "/Applications/Wireshark.app/Contents/MacOS/dumpcap")
# Test/lab only: a named pipe the *device owner* designates as an extra capture source.
EXTRA_SOURCE_ENV = "SIX_AGENT_EXTRA_CAPTURE_SOURCE"


def find_dumpcap() -> str:
    for p in (shutil.which("dumpcap"), *DUMPCAP_LOCATIONS):
        if p and os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    raise OpError("capture_unavailable", "dumpcap (Wireshark) is not installed on this device")


def interfaces(dumpcap: str) -> list[str]:
    out = subprocess.run([dumpcap, "-D", "-M"], capture_output=True, text=True, timeout=20,  # noqa: S603
                         check=False)
    if out.returncode != 0:
        raise OpError("capture_unavailable", f"dumpcap could not list interfaces: "
                                             f"{out.stderr.strip()[:200]}")
    names = [n for entry in json.loads(out.stdout) for n, d in entry.items() if not d.get("extcap")]
    extra = os.environ.get(EXTRA_SOURCE_ENV)
    if extra and os.path.exists(extra) and stat.S_ISFIFO(os.stat(extra).st_mode):
        names.append(extra)
    return names


def default_interface() -> str | None:
    """Interface of the IPv4 default route (UDP connect sends no packet)."""
    import psutil

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # TEST-NET-1: no datagram is sent by connect()
            local = s.getsockname()[0]
    except OSError:
        return None
    for name, addrs in psutil.net_if_addrs().items():
        if any(a.address == local for a in addrs):
            return name
    return None


def resolve(hosts: list[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for h in hosts:
        try:
            ip = ipaddress.ip_address(h)
            out[h] = [str(ip)]
            continue
        except ValueError:
            pass
        try:
            infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
            out[h] = sorted({str(i[4][0]).split("%")[0] for i in infos})
        except OSError:
            out[h] = []
    return out


def build_filter(resolved: dict[str, list[str]], include_stun: bool,
                 ports: dict[str, list[int]] | None = None) -> str:
    """BPF from parsed addresses only; hosts the controller limited to ports get ``and port``."""
    by_ip: dict[str, set[int] | None] = {}
    for host, addrs in resolved.items():
        allowed = set((ports or {}).get(host) or []) or None
        for a in addrs:
            ip = str(ipaddress.ip_address(a))  # raises for anything that is not an address
            if ip not in by_ip:
                by_ip[ip] = allowed
            elif by_ip[ip] is None or allowed is None:
                by_ip[ip] = None  # any-port wins for a shared address
            else:
                by_ip[ip] = by_ip[ip] | allowed
    parts = []
    for ip, allowed in by_ip.items():
        if allowed:
            plist = " or ".join(f"port {int(p)}" for p in sorted(allowed))
            parts.append(f"(host {ip} and ({plist}))")
        else:
            parts.append(f"host {ip}")
    if include_stun:
        parts += [f"(udp and udp[12:4] = {STUN_COOKIE})",
                  f"(ip6 and ip6[6] = 17 and ip6[52:4] = {STUN_COOKIE})"]
    if not parts:
        raise OpError("nothing_to_capture", "none of the in-scope hosts resolved on this device")
    return " or ".join(parts)


def explain_failure(stderr: str, iface: str) -> tuple[str, str]:
    """dumpcap's stderr → (code, one-line message). Its own advice targets the Wireshark GUI."""
    lines = [ln.strip() for ln in stderr.splitlines() if ln.strip().startswith("dumpcap:")]
    first = lines[0].removeprefix("dumpcap:").strip() if lines else ""
    if re.search(r"permission|not permitted", stderr, re.I):
        return ("capture_permission_denied",
                f"this device's user may not capture on {iface} ({first or 'permission denied'}). "
                "Fix: on macOS install Wireshark's ChmodBPF (`brew install --cask "
                "wireshark-chmodbpf`, then log out and in); on Linux grant dumpcap "
                "cap_net_raw,cap_net_admin or add the user to the wireshark group.")
    return "capture_failed", (first or stderr.strip()[-300:] or "dumpcap failed")[:300]


def capture(params: dict[str, Any], _ctx: dict[str, Any]) -> dict[str, Any]:
    dumpcap = find_dumpcap()
    names = interfaces(dumpcap)
    iface = params.get("interface") or default_interface()
    if not iface or iface not in names:
        raise OpError("bad_params", f"interface {iface!r} is not a capture interface on this device")
    resolved = resolve(params["hosts"])
    bpf = build_filter(resolved, params["include_stun"], params.get("ports"))
    duration, max_kb = params["duration_s"], params["max_kb"]
    with tempfile.TemporaryDirectory(prefix="six-agent-cap-") as tmp:
        path = Path(tmp) / "capture.pcapng"
        argv = [dumpcap, "-i", iface, "-f", bpf, "-w", str(path), "-a", f"duration:{duration}",
                "-a", f"filesize:{max_kb}", "-q"]
        if params.get("snaplen"):
            argv += ["-s", str(params["snaplen"])]
        activity.say(f"● CAPTURING packets on {iface} to/from {', '.join(params['hosts'])} for up "
                     f"to {duration} s / {max_kb} KB (requested by the controller)")
        t0 = time.monotonic()
        try:
            res = subprocess.run(argv, capture_output=True, text=True,  # noqa: S603 — validated
                                 timeout=duration + 20, check=False, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired as e:
            raise OpError("timeout", "dumpcap did not stop at its duration limit") from e
        finally:
            activity.say(f"■ capture finished after {time.monotonic() - t0:.0f} s")
        err = (res.stderr or "").strip()
        if res.returncode != 0 and not path.exists():
            raise OpError(*explain_failure(err, iface))
        blob = path.read_bytes() if path.exists() else b""
    if len(blob) > (max_kb + 64) * 1024:
        raise OpError("too_large", "capture exceeded its size limit")
    return {"interface": iface, "filter": bpf, "resolved": resolved, "include_stun":
            params["include_stun"], "duration_s": duration, "max_kb": max_kb,
            "elapsed_s": round(time.monotonic() - t0, 1), "_blob": blob}
