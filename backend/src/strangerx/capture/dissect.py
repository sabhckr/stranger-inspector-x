"""Run TShark over a capture file and yield normalised per-packet metadata.

TShark is run with name resolution off (``-n``: no reverse DNS lookups leave this machine), an
isolated empty configuration directory (the operator's Wireshark profile cannot change the
output), and only the fields this TShark build actually has (names vary between versions).
Payload bytes are never requested; HTTP request targets are not extracted (they can carry
tokens).
"""

from __future__ import annotations

import os
import subprocess
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from strangerx.capture.tools import available_fields
from strangerx.core.errors import CollectorError

FIELDS = [
    "frame.number", "frame.time_epoch", "frame.len", "frame.protocols",
    "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "tcp.stream", "tcp.flags.syn", "tcp.flags.ack",
    "tcp.flags.fin", "tcp.flags.reset", "tcp.len", "tcp.analysis.retransmission",
    "tcp.analysis.fast_retransmission", "tcp.analysis.lost_segment",
    "tcp.analysis.duplicate_ack", "tcp.analysis.ack_rtt", "tcp.analysis.initial_rtt",
    "udp.srcport", "udp.dstport", "udp.stream",
    "dns.id", "dns.flags.response", "dns.qry.name", "dns.qry.type", "dns.flags.rcode",
    "dns.a", "dns.aaaa", "dns.cname",
    "tls.handshake.type", "tls.handshake.extensions_server_name",
    "tls.handshake.extensions_alpn_str", "tls.handshake.version",
    "tls.handshake.extensions.supported_version", "tls.handshake.ciphersuite",
    "tls.alert_message.desc",
    "quic.version", "quic.long.packet_type",
    "http.request.method", "http.host", "http.response.code",
    "stun.type", "stun.att.type", "stun.att.family", "stun.att.ipv4", "stun.att.ipv6",
    "stun.att.port", "stun.att.lifetime", "stun.att.error.class", "stun.att.error",
    "stun.att.transp", "stun.att.username", "stun.att.software", "stun.att.realm",
    "rtp.ssrc", "rtp.p_type", "rtcp.pt", "dtls.handshake.type", "dtls.record.version",
]
HEURISTICS = ["rtp_udp", "rtp_stun", "dtls_stun"]
AGG = "\x1f"  # unit separator: never appears in dissected field text


def _bool(v: str) -> bool:
    return v in ("1", "True", "true")


def _int(v: str) -> int | None:
    if not v:
        return None
    try:
        return int(v, 16) if v.startswith("0x") else int(v)
    except ValueError:
        return None


def _float(v: str) -> float | None:
    try:
        return float(v) if v else None
    except ValueError:
        return None


@dataclass
class DissectResult:
    packets: int = 0
    warnings: list[str] = field(default_factory=list)
    truncated: bool = False


class Packet(dict[str, Any]):
    """One frame's fields: scalars for single-valued fields, lists for multi-valued ones."""

    def first(self, name: str) -> str:
        v = self.get(name) or []
        return v[0] if v else ""

    def all(self, name: str) -> list[str]:
        return list(self.get(name) or [])

    def flag(self, name: str) -> bool:
        return _bool(self.first(name))

    def num(self, name: str) -> int | None:
        return _int(self.first(name))

    def real(self, name: str) -> float | None:
        return _float(self.first(name))


def _command(tshark: str, path: Path, fields: list[str]) -> list[str]:
    cmd = [tshark, "-n", "-r", str(path), "-T", "fields", "-E", "header=n", "-E", "separator=/t",
           "-E", "occurrence=a", "-E", f"aggregator={AGG}", "-E", "quote=n"]
    for h in HEURISTICS:
        cmd += ["--enable-heuristic", h]
    for f in fields:
        cmd += ["-e", f]
    return cmd


def dissect(tshark: str, path: Path, result: DissectResult, timeout: float = 900
            ) -> Iterator[Packet]:
    known = available_fields(tshark)
    fields = [f for f in FIELDS if f in known]
    missing = [f for f in FIELDS if f not in known]
    if missing:
        result.warnings.append(f"this TShark build lacks {len(missing)} field(s): "
                               f"{', '.join(missing[:8])}")
    with tempfile.TemporaryDirectory(prefix="six-tshark-") as cfg, \
            tempfile.TemporaryFile() as err:
        env = {**os.environ, "WIRESHARK_CONFIG_DIR": cfg}
        proc = subprocess.Popen(_command(tshark, path, fields), stdout=subprocess.PIPE,
                                stderr=err, text=True, env=env, bufsize=1 << 16)
        assert proc.stdout is not None
        try:
            for line in proc.stdout:
                cols = line.rstrip("\n").split("\t")
                if len(cols) != len(fields):
                    continue
                pkt = Packet()
                for name, value in zip(fields, cols, strict=True):
                    if value:
                        pkt[name] = value.split(AGG)
                result.packets += 1
                yield pkt
            proc.wait(timeout=timeout)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        err.seek(0)
        stderr = err.read().decode("utf-8", "replace").strip()
    if "cut short in the middle of a packet" in stderr or "appears to be damaged" in stderr:
        result.truncated = True
        result.warnings.append("TShark: the capture ends mid-packet; analysed what was complete")
    elif proc.returncode not in (0, None):
        if result.packets == 0:
            raise CollectorError(f"tshark could not read the capture: {stderr[:300]}",
                                 hint="check that the file is a valid PCAP/PCAPNG")
        result.warnings.append(f"tshark exited with {proc.returncode}: {stderr[:300]}")
