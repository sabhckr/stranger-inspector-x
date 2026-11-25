from __future__ import annotations

import platform
import socket
from pathlib import Path
from typing import Any

from six_agent import __version__


def _linux_pretty() -> str | None:
    p = Path("/etc/os-release")
    if p.exists():
        for line in p.read_text().splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip('"')
    return None


def system_info(_params: dict[str, Any], _ctx: dict[str, Any]) -> dict[str, Any]:
    sysname = platform.system()
    if sysname == "Darwin":
        os_name, os_version = "macOS", platform.mac_ver()[0]
    elif sysname == "Linux":
        os_name, os_version = "Linux", _linux_pretty() or platform.release()
    elif sysname == "Windows":
        os_name, os_version = "Windows", platform.version()
    else:
        os_name, os_version = sysname, platform.release()
    return {"os": os_name, "os_version": os_version, "kernel": platform.release(),
            "arch": platform.machine(), "hostname": socket.gethostname(),
            "python": platform.python_version(), "agent_version": __version__}
