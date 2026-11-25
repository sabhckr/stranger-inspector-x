"""Address helpers and the only subprocess wrapper the agent has.

``run_fixed`` executes one of a closed set of read-only system tools with fixed arguments. It
never uses a shell and never receives anything from the controller.
"""

from __future__ import annotations

import ipaddress
import subprocess

_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_DOC = [ipaddress.ip_network(n) for n in
        ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]

ALLOWED_COMMANDS = {
    ("/sbin/route", "-n", "get", "default"),
    ("/sbin/route", "-n", "get", "-inet6", "default"),
    ("/usr/sbin/scutil", "--dns"),
}


class OpError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code, self.message = code, message


def run_fixed(argv: tuple[str, ...], timeout: float = 5.0) -> str:
    if argv not in ALLOWED_COMMANDS:  # defence in depth: nothing else can ever be run
        raise OpError("not_allowed", f"command {argv[0]} is not on the agent's fixed list")
    try:
        res = subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout,  # noqa: S603
                             check=False, env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired) as e:
        raise OpError("command_failed", f"{argv[0]}: {e}") from e
    return res.stdout


def classify(addr: str | None) -> str:
    if not addr:
        return "unknown"
    try:
        ip = ipaddress.ip_address(addr.split("%")[0].strip("[]"))
    except ValueError:
        return "unknown"
    if ip.is_unspecified:
        return "unspecified"
    if any(ip in n for n in _DOC):
        return "public"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT:
        return "cgnat"
    if isinstance(ip, ipaddress.IPv6Address) and ip in ipaddress.ip_network("fc00::/7"):
        return "ula"
    if ip.is_private:
        return "private"
    return "public" if ip.is_global else "unknown"


def mac_oui(mac: str | None) -> str | None:
    """Keep only the vendor prefix: ``a4:83:e7:12:34:56`` → ``a4:83:e7:xx:xx:xx``."""
    if not mac:
        return None
    parts = mac.replace("-", ":").lower().split(":")
    if len(parts) != 6 or parts == ["00"] * 6:
        return None
    return ":".join([*parts[:3], "xx", "xx", "xx"])
