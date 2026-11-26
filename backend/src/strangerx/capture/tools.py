"""Wireshark tool discovery: dumpcap (capture) and tshark (dissection).

Only fixed argument vectors are ever executed; interface names come from dumpcap's own list and
capture filters are built by ``strangerx.capture.scopefilter`` from validated IP addresses.
"""

from __future__ import annotations

import json
import platform
import re
import shutil
import subprocess
import threading
from dataclasses import dataclass, field
from typing import Any

from strangerx.core.errors import CapturePermissionDenied, CaptureUnavailable
from strangerx.core.settings import Settings

_lock = threading.Lock()
_field_cache: dict[str, frozenset[str]] = {}


def permission_hint() -> str:
    system = platform.system()
    if system == "Darwin":
        return ("macOS only lets root open /dev/bpf* by default. Install Wireshark's ChmodBPF helper "
                "(`brew install --cask wireshark-chmodbpf`, then log out and back in) so members of "
                "the access_bpf group can capture; do not run the controller as root.")
    if system == "Linux":
        return ("Grant dumpcap the capture capabilities (`sudo setcap cap_net_raw,cap_net_admin=eip "
                "$(command -v dumpcap)`) or add your user to the 'wireshark' group; do not run the "
                "controller as root.")
    return "Run the Wireshark/Npcap installer and allow non-admin capture."


@dataclass
class Tools:
    tshark: str | None
    dumpcap: str | None
    tshark_version: str | None = None
    dumpcap_version: str | None = None
    problems: list[str] = field(default_factory=list)

    @property
    def can_analyze(self) -> bool:
        return self.tshark is not None and self.tshark_version is not None

    @property
    def can_capture(self) -> bool:
        return self.dumpcap is not None and self.dumpcap_version is not None

    def to_dict(self) -> dict[str, Any]:
        return {"tshark": self.tshark, "tshark_version": self.tshark_version,
                "dumpcap": self.dumpcap, "dumpcap_version": self.dumpcap_version,
                "can_analyze": self.can_analyze, "can_capture": self.can_capture,
                "problems": self.problems}

    def require_tshark(self) -> str:
        if not self.can_analyze:
            raise CaptureUnavailable("tshark is not available, so captures cannot be analysed",
                                     hint="install Wireshark's command-line tools (`brew install "
                                          "wireshark` on macOS, `apt install tshark` on Debian/"
                                          "Ubuntu) or set SIX_TSHARK_PATH",
                                     problems=self.problems)
        assert self.tshark
        return self.tshark

    def require_dumpcap(self) -> str:
        if not self.can_capture:
            raise CaptureUnavailable("dumpcap is not available, so live capture is not possible",
                                     hint="install Wireshark's command-line tools or set "
                                          "SIX_DUMPCAP_PATH; PCAP import still works with tshark",
                                     problems=self.problems)
        assert self.dumpcap
        return self.dumpcap


def _version(path: str) -> str | None:
    out = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=15,
                         check=False)
    m = re.search(r"(\d+\.\d+\.\d+)", out.stdout + out.stderr)
    return m.group(1) if m else None


def detect(settings: Settings) -> Tools:
    t = Tools(settings.tshark_path or shutil.which("tshark"),
              settings.dumpcap_path or shutil.which("dumpcap"))
    for name in ("tshark", "dumpcap"):
        path = getattr(t, name)
        if path is None:
            t.problems.append(f"{name} not found on PATH")
            continue
        try:
            v = _version(path)
        except (OSError, subprocess.TimeoutExpired) as exc:
            t.problems.append(f"{name} at {path} could not run: {exc}")
            continue
        if v is None:
            t.problems.append(f"{name} at {path} did not report a version")
        setattr(t, f"{name}_version", v)
    return t


def available_fields(tshark: str) -> frozenset[str]:
    """Field names this tshark build knows (names differ between Wireshark versions)."""
    with _lock:
        if tshark in _field_cache:
            return _field_cache[tshark]
    out = subprocess.run([tshark, "-G", "fields"], capture_output=True, text=True, timeout=120,
                         check=False)
    names = frozenset(line.split("\t")[2] for line in out.stdout.splitlines()
                      if line.startswith("F\t") and line.count("\t") >= 2)
    with _lock:
        _field_cache[tshark] = names
    return names


def list_interfaces(dumpcap: str) -> list[dict[str, Any]]:
    out = subprocess.run([dumpcap, "-D", "-M"], capture_output=True, text=True, timeout=20,
                         check=False)
    if out.returncode != 0:
        raise CaptureUnavailable(f"dumpcap could not list interfaces: {out.stderr.strip()[:300]}",
                                 hint=permission_hint())
    try:
        raw = json.loads(out.stdout)
    except json.JSONDecodeError as exc:
        raise CaptureUnavailable("dumpcap returned an unexpected interface list",
                                 hint="check the Wireshark installation") from exc
    result = []
    for entry in raw:
        for name, d in entry.items():
            result.append({"name": name, "friendly_name": d.get("friendly_name"),
                           "addresses": d.get("addrs") or [], "loopback": bool(d.get("loopback")),
                           "extcap": bool(d.get("extcap"))})
    return [i for i in result if not i["extcap"]]


def check_access(dumpcap: str, interface: str) -> dict[str, Any]:
    """Open the interface briefly (``dumpcap -L``) to learn whether capture is permitted."""
    out = subprocess.run([dumpcap, "-i", interface, "-L"], capture_output=True, text=True,
                         timeout=20, check=False)
    if out.returncode == 0:
        return {"ok": True, "interface": interface}
    msg = (out.stderr or out.stdout).strip()
    if re.search(r"permission|not permitted|access denied", msg, re.I):
        return {"ok": False, "interface": interface, "code": CapturePermissionDenied.code,
                "message": "this user may not capture on the interface", "hint": permission_hint(),
                "tool_output": msg[:400]}
    return {"ok": False, "interface": interface, "code": "capture_unavailable",
            "message": msg[:400] or "dumpcap could not open the interface",
            "hint": "check that the interface exists and is up"}
