"""Minimal STUN binding client (RFC 5389) for NAT mapping checks against approved servers."""

from __future__ import annotations

import ipaddress
import os
import socket
import struct
import time
from typing import Any

MAGIC = 0x2112A442
BINDING_REQUEST, BINDING_SUCCESS = 0x0001, 0x0101
ATTR_MAPPED, ATTR_XOR_MAPPED = 0x0001, 0x0020


def build_request(txid: bytes) -> bytes:
    return struct.pack("!HHI", BINDING_REQUEST, 0, MAGIC) + txid


def parse_response(data: bytes, txid: bytes) -> tuple[str, int] | None:
    if len(data) < 20:
        return None
    mtype, length, cookie = struct.unpack("!HHI", data[:8])
    if mtype != BINDING_SUCCESS or cookie != MAGIC or data[8:20] != txid:
        return None
    pos, end = 20, min(len(data), 20 + length)
    mapped = None
    while pos + 4 <= end:
        atype, alen = struct.unpack("!HH", data[pos:pos + 4])
        val = data[pos + 4:pos + 4 + alen]
        if atype in (ATTR_XOR_MAPPED, ATTR_MAPPED) and len(val) >= 8:
            fam, port = val[1], struct.unpack("!H", val[2:4])[0]
            raw = val[4:8] if fam == 1 else val[4:20]
            if atype == ATTR_XOR_MAPPED:
                port ^= MAGIC >> 16
                key = struct.pack("!I", MAGIC) + (txid if fam == 2 else b"")
                raw = bytes(b ^ key[i] for i, b in enumerate(raw))
            addr = str(ipaddress.ip_address(raw))
            if atype == ATTR_XOR_MAPPED:
                return addr, port
            mapped = (addr, port)
        pos += 4 + alen + (-alen % 4)
    return mapped


def build_success(txid: bytes, addr: str, port: int) -> bytes:
    """Used by tests and the e2e harness to act as a STUN server."""
    ip = ipaddress.ip_address(addr)
    fam = 1 if ip.version == 4 else 2
    key = struct.pack("!I", MAGIC) + (txid if fam == 2 else b"")
    xaddr = bytes(b ^ key[i] for i, b in enumerate(ip.packed))
    val = struct.pack("!BBH", 0, fam, port ^ (MAGIC >> 16)) + xaddr
    attr = struct.pack("!HH", ATTR_XOR_MAPPED, len(val)) + val
    return struct.pack("!HHI", BINDING_SUCCESS, len(attr), MAGIC) + txid + attr


def binding(sock: socket.socket, server: tuple[str, int], timeout: float = 1.5,
            tries: int = 2) -> dict[str, Any]:
    txid = os.urandom(12)
    t0 = time.perf_counter()
    for _ in range(tries):
        try:
            sock.sendto(build_request(txid), server)
            sock.settimeout(timeout)
            while True:
                data, _src = sock.recvfrom(2048)
                got = parse_response(data, txid)
                if got:
                    return {"mapped_address": got[0], "mapped_port": got[1],
                            "ms": round((time.perf_counter() - t0) * 1000, 1), "error": None}
        except TimeoutError:
            continue
        except OSError as e:
            return {"mapped_address": None, "mapped_port": None, "ms": None, "error": str(e)}
    return {"mapped_address": None, "mapped_port": None, "ms": None, "error": "no response"}
