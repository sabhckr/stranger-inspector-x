"""Dependency-free PCAP / PCAPNG validation and summary.

Used before anything else touches an imported or freshly captured file: it rejects files that
are not captures, recognises compressed files, and reports format, link types, packet count, time
range and whether the file ends mid-record (an incomplete capture). Packet contents are never
interpreted here; dissection is TShark's job.
"""

from __future__ import annotations

import struct
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

from strangerx.core.errors import ValidationFailed

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),  # little-endian, microseconds
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),  # nanoseconds
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
PCAPNG_SHB = 0x0A0D0D0A
PCAPNG_BOM = 0x1A2B3C4D
COMPRESSED = {b"\x1f\x8b": "gzip", b"\x28\xb5\x2f\xfd": "zstd", b"\x04\x22\x4d\x18": "lz4"}
LINKTYPES = {0: "null", 1: "ethernet", 101: "raw_ip", 105: "ieee802_11", 108: "loop",
             113: "linux_sll", 127: "ieee802_11_radiotap", 228: "ipv4", 229: "ipv6",
             276: "linux_sll2"}


class InvalidCapture(ValidationFailed):
    code = "invalid_capture"


@dataclass
class FileInfo:
    format: str  # pcap | pcapng
    packets: int = 0
    link_types: list[str] = field(default_factory=list)
    snaplen: int | None = None
    first_ts: float | None = None
    last_ts: float | None = None
    truncated: bool = False
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["duration_s"] = (round(self.last_ts - self.first_ts, 6)
                           if self.first_ts is not None and self.last_ts is not None else None)
        return d

    def _ts(self, t: float) -> None:
        self.first_ts = t if self.first_ts is None else min(self.first_ts, t)
        self.last_ts = t if self.last_ts is None else max(self.last_ts, t)


def _lt(n: int) -> str:
    return LINKTYPES.get(n, f"linktype_{n}")


def inspect(path: Path) -> FileInfo:
    with path.open("rb") as fh:
        head = fh.read(4)
        if len(head) < 4:
            raise InvalidCapture("file is empty or too short to be a capture",
                                 hint="choose a .pcap or .pcapng file")
        for magic, name in COMPRESSED.items():
            if head.startswith(magic):
                raise InvalidCapture(f"file is {name}-compressed",
                                     hint=f"decompress it first (e.g. `{name} -d`), then import "
                                          "the .pcap/.pcapng")
        fh.seek(0)
        if head in PCAP_MAGICS:
            return _pcap(fh, head)
        if struct.unpack("<I", head)[0] == PCAPNG_SHB:
            return _pcapng(fh)
    raise InvalidCapture("not a PCAP or PCAPNG file (unknown magic number)",
                         hint="export the capture from Wireshark as pcapng; other formats "
                              "(e.g. ETL, snoop) are not supported")


def _pcap(fh: BinaryIO, magic: bytes) -> FileInfo:
    endian, tsres = PCAP_MAGICS[magic]
    hdr = fh.read(24)
    if len(hdr) < 24:
        raise InvalidCapture("PCAP global header is incomplete")
    _, major, _minor, _tz, _sig, snaplen, network = struct.unpack(endian + "IHHiIII", hdr)
    if major != 2:
        raise InvalidCapture(f"unsupported PCAP major version {major}")
    info = FileInfo("pcap", snaplen=snaplen, link_types=[_lt(network & 0x0FFFFFFF)])
    rec = struct.Struct(endian + "IIII")
    while True:
        h = fh.read(16)
        if not h:
            break
        if len(h) < 16:
            info.truncated = True
            break
        sec, frac, incl, _orig = rec.unpack(h)
        if incl > 0x4000000:  # 64 MiB: not a real record, the file is corrupt
            info.truncated = True
            info.warnings.append(f"record {info.packets + 1} has an impossible length {incl}")
            break
        if len(fh.read(incl)) < incl:
            info.truncated = True
            break
        info.packets += 1
        info._ts(sec + frac / tsres)
    if info.truncated:
        info.warnings.append("the file ends in the middle of a packet record (incomplete capture)")
    return info


def _pcapng(fh: BinaryIO) -> FileInfo:
    info = FileInfo("pcapng")
    endian = "<"
    tsres: list[float] = []  # per interface, ticks per second
    seen_shb = False
    while True:
        h = fh.read(8)
        if not h:
            break
        if len(h) < 8:
            info.truncated = True
            break
        btype = struct.unpack("<I", h[:4])[0]
        if btype == PCAPNG_SHB:
            bom = fh.read(4)
            if len(bom) < 4:
                info.truncated = True
                break
            if struct.unpack("<I", bom)[0] == PCAPNG_BOM:
                endian = "<"
            elif struct.unpack(">I", bom)[0] == PCAPNG_BOM:
                endian = ">"
            else:
                raise InvalidCapture("PCAPNG section header has a bad byte-order magic")
            blen = struct.unpack(endian + "I", h[4:8])[0]
            body_len = blen - 12
            seen_shb = True
            tsres = []  # interface ids restart in each section
        else:
            if not seen_shb:
                raise InvalidCapture("PCAPNG file does not start with a section header")
            btype, blen = struct.unpack(endian + "II", h)
            body_len = blen - 8
        if blen < 12 or blen % 4 or blen > 0x4000000:
            info.truncated = True
            info.warnings.append(f"block with invalid length {blen}")
            break
        body = fh.read(body_len)
        if len(body) < body_len:
            info.truncated = True
            break
        if btype == 1 and len(body) >= 12:  # interface description
            link, _res, snap = struct.unpack(endian + "HHI", body[:8])
            info.link_types.append(_lt(link))
            info.snaplen = snap if info.snaplen is None else max(info.snaplen, snap)
            tsres.append(_if_tsresol(body[8:-4], endian))
        elif btype in (6, 2) and len(body) >= 20:  # enhanced / obsolete packet block
            if btype == 6:
                iface, hi, lo = struct.unpack(endian + "III", body[:12])
            else:
                iface, _drops, hi, lo = struct.unpack(endian + "HHII", body[:12])
            res = tsres[iface] if iface < len(tsres) else 1_000_000.0
            info.packets += 1
            info._ts(((hi << 32) | lo) / res)
        elif btype == 3:  # simple packet block (no timestamp)
            info.packets += 1
    if info.truncated:
        info.warnings.append("the file ends in the middle of a block (incomplete capture)")
    if not seen_shb:
        raise InvalidCapture("PCAPNG file has no section header")
    info.link_types = list(dict.fromkeys(info.link_types))
    return info


def _if_tsresol(opts: bytes, endian: str) -> float:
    i = 0
    while i + 4 <= len(opts):
        code, length = struct.unpack(endian + "HH", opts[i:i + 4])
        if code == 0:
            break
        val = opts[i + 4:i + 4 + length]
        if code == 9 and length >= 1:
            b = val[0]
            return float(2 ** (b & 0x7F)) if b & 0x80 else float(10 ** b)
        i += 4 + length + (-length % 4)
    return 1_000_000.0
