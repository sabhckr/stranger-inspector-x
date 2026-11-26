"""Synthetic but protocol-correct capture fixtures.

Every packet is built byte-for-byte from the relevant RFC (Ethernet/IPv4/IPv6/TCP/UDP, DNS, TLS
1.2/1.3 ClientHello/ServerHello, a real QUIC v1 Initial with RFC 9001 packet protection, STUN/
TURN with XOR addresses, DTLS 1.2 ClientHello and RTP) so that TShark dissects them as it would
real traffic. Addresses come from the documentation ranges (192.0.2/24, 198.51.100/24,
203.0.113/24, 2001:db8::/32) and the RFC 1918 range. Nothing here was captured from a network.
"""

from __future__ import annotations

import ipaddress
import os
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

COOKIE = 0x2112A442


# ----------------------------------------------------------------------------- link/net/transport

def _csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def _ip(src: str, dst: str, proto: int, payload: bytes) -> tuple[bytes, int]:
    s, d = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    if s.version == 4:
        hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0x4000, 64, proto, 0,
                          s.packed, d.packed)
        hdr = hdr[:10] + struct.pack("!H", _csum(hdr)) + hdr[12:]
        return hdr + payload, 0x0800
    hdr = struct.pack("!IHBB16s16s", 0x60000000, len(payload), proto, 64, s.packed, d.packed)
    return hdr + payload, 0x86DD


def _pseudo(src: str, dst: str, proto: int, length: int) -> bytes:
    s, d = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    if s.version == 4:
        return s.packed + d.packed + struct.pack("!BBH", 0, proto, length)
    return s.packed + d.packed + struct.pack("!IxxxB", length, proto)


def udp(src: str, sport: int, dst: str, dport: int, payload: bytes) -> bytes:
    seg = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    c = _csum(_pseudo(src, dst, 17, len(seg)) + seg) or 0xFFFF
    seg = seg[:6] + struct.pack("!H", c) + seg[8:]
    return _eth(*_ip(src, dst, 17, seg))


def tcp(src: str, sport: int, dst: str, dport: int, seq: int, ack: int, flags: str,
        payload: bytes = b"") -> bytes:
    f = sum({"F": 1, "S": 2, "R": 4, "P": 8, "A": 16}[c] for c in flags)
    seg = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, f, 65535, 0, 0) + payload
    c = _csum(_pseudo(src, dst, 6, len(seg)) + seg)
    seg = seg[:16] + struct.pack("!H", c) + seg[18:]
    return _eth(*_ip(src, dst, 6, seg))


def _eth(packet: bytes, ethertype: int) -> bytes:
    return bytes.fromhex("02000000000102000000000a") + struct.pack("!H", ethertype) + packet


# ----------------------------------------------------------------------------- application layers

def dns_query(qid: int, name: str, qtype: int = 1) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)


def dns_response(qid: int, name: str, qtype: int, answers: list[str], rcode: int = 0) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    body = q + struct.pack("!HH", qtype, 1)
    for a in answers:
        rdata = ipaddress.ip_address(a).packed
        body += struct.pack("!HHHIH", 0xC00C, qtype, 1, 60, len(rdata)) + rdata
    return struct.pack("!HHHHHH", qid, 0x8180 | rcode, 1, len(answers), 0, 0) + body


def _ext(t: int, data: bytes) -> bytes:
    return struct.pack("!HH", t, len(data)) + data


def client_hello_body(sni: str, alpn: list[str], versions: tuple[int, ...] = (0x0304, 0x0303),
                      quic_params: bool = False) -> bytes:
    name = sni.encode()
    exts = _ext(0, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name)
    protos = b"".join(bytes([len(p)]) + p.encode() for p in alpn)
    exts += _ext(16, struct.pack("!H", len(protos)) + protos)
    exts += _ext(43, bytes([2 * len(versions)]) + b"".join(struct.pack("!H", v) for v in versions))
    exts += _ext(10, struct.pack("!HH", 2, 0x001D))  # supported_groups: x25519
    exts += _ext(13, struct.pack("!HH", 2, 0x0403))  # signature_algorithms
    exts += _ext(51, struct.pack("!HHH", 36, 0x001D, 32) + os.urandom(32))  # key_share
    if quic_params:
        exts += _ext(0x39, bytes.fromhex("0104800075300304800047e4"))
    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32)
            + struct.pack("!H", 4) + b"\x13\x01\x13\x02" + b"\x01\x00"
            + struct.pack("!H", len(exts)) + exts)
    return b"\x01" + len(body).to_bytes(3, "big") + body


def tls_record(handshake: bytes, record_version: int = 0x0301) -> bytes:
    return struct.pack("!BHH", 22, record_version, len(handshake)) + handshake


def server_hello(version: int, alpn: str | None = None) -> bytes:
    exts = b""
    legacy = version
    if version == 0x0304:
        legacy = 0x0303
        exts += _ext(43, struct.pack("!H", 0x0304))
        exts += _ext(51, struct.pack("!HH", 0x001D, 32) + os.urandom(32))
    if alpn:
        p = alpn.encode()
        exts += _ext(16, struct.pack("!HB", len(p) + 1, len(p)) + p)
    cipher = 0x1301 if version == 0x0304 else 0x002F
    body = (struct.pack("!H", legacy) + os.urandom(32) + b"\x20" + os.urandom(32)
            + struct.pack("!HB", cipher, 0))
    if exts:
        body += struct.pack("!H", len(exts)) + exts
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return tls_record(hs, 0x0303 if version >= 0x0303 else version)


def _hkdf_label(secret: bytes, label: str, length: int) -> bytes:
    full = b"tls13 " + label.encode()
    info = struct.pack("!H", length) + bytes([len(full)]) + full + b"\0"
    return HKDFExpand(hashes.SHA256(), length, info).derive(secret)


def quic_initial(dcid: bytes, scid: bytes, sni: str, alpn: list[str]) -> bytes:
    """A client QUIC v1 Initial packet protected exactly as RFC 9001 §5 specifies."""
    import hmac
    salt = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
    initial = hmac.new(salt, dcid, "sha256").digest()
    client = _hkdf_label(initial, "client in", 32)
    key, iv, hp = (_hkdf_label(client, "quic key", 16), _hkdf_label(client, "quic iv", 12),
                   _hkdf_label(client, "quic hp", 16))
    ch = client_hello_body(sni, alpn, versions=(0x0304,), quic_params=True)
    crypto = b"\x06\x00" + _varint(len(ch)) + ch  # CRYPTO frame, offset 0
    pn_len = 4
    plain = crypto + b"\x00" * (1162 - len(crypto))  # PADDING to a 1200-byte datagram
    pn = 0
    header = (bytes([0xC0 | (pn_len - 1)]) + struct.pack("!I", 1) + bytes([len(dcid)]) + dcid
              + bytes([len(scid)]) + scid + b"\x00"  # token length 0
              + _varint(len(plain) + pn_len + 16, 2) + pn.to_bytes(pn_len, "big"))
    nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big"), strict=True))
    ct = AESGCM(key).encrypt(nonce, plain, header)
    sample = ct[4 - pn_len:4 - pn_len + 16]
    enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = enc.update(sample) + enc.finalize()
    h = bytearray(header)
    h[0] ^= mask[0] & 0x0F
    for i in range(pn_len):
        h[len(h) - pn_len + i] ^= mask[1 + i]
    return bytes(h) + ct


def _varint(v: int, size: int | None = None) -> bytes:
    if size == 2 or (size is None and v < 16384 and v >= 64):
        return struct.pack("!H", 0x4000 | v)
    if size is None and v < 64:
        return bytes([v])
    return struct.pack("!I", 0x80000000 | v)


def _xaddr(ip: str, port: int, tid: bytes) -> bytes:
    a = ipaddress.ip_address(ip)
    xport = port ^ (COOKIE >> 16)
    if a.version == 4:
        return struct.pack("!BBHI", 0, 1, xport, int(a) ^ COOKIE)
    key = struct.pack("!I", COOKIE) + tid
    return struct.pack("!BBH", 0, 2, xport) + bytes(x ^ y for x, y in zip(a.packed, key, strict=True))


def _att(t: int, v: bytes) -> bytes:
    return struct.pack("!HH", t, len(v)) + v + b"\0" * (-len(v) % 4)


def stun(msg_type: int, tid: bytes, attrs: list[tuple[int, bytes]], fingerprint: bool = True) -> bytes:
    body = b"".join(_att(t, v) for t, v in attrs)
    if fingerprint:
        msg = struct.pack("!HHI", msg_type, len(body) + 8, COOKIE) + tid + body
        crc = (zlib.crc32(msg) ^ 0x5354554E) & 0xFFFFFFFF
        body += _att(0x8028, struct.pack("!I", crc))
    return struct.pack("!HHI", msg_type, len(body), COOKIE) + tid + body


def xor_mapped(ip: str, port: int, tid: bytes, t: int = 0x0020) -> tuple[int, bytes]:
    return t, _xaddr(ip, port, tid)


def dtls_client_hello() -> bytes:
    exts = _ext(14, struct.pack("!HHB", 2, 0x0001, 0)) + _ext(23, b"") + _ext(65281, b"\x00")
    body = (b"\xfe\xfd" + os.urandom(32) + b"\x00" + b"\x00" + struct.pack("!H", 2) + b"\xc0\x2b"
            + b"\x01\x00" + struct.pack("!H", len(exts)) + exts)
    hs = (b"\x01" + len(body).to_bytes(3, "big") + struct.pack("!H", 0) + b"\x00\x00\x00"
          + len(body).to_bytes(3, "big") + body)
    return struct.pack("!BHHHIH", 22, 0xFEFF, 0, 0, 0, len(hs)) + hs


def rtp(seq: int, ts: int, ssrc: int, pt: int = 111) -> bytes:
    return struct.pack("!BBHII", 0x80, pt, seq, ts, ssrc) + os.urandom(80)


# ----------------------------------------------------------------------------- file writers

@dataclass
class Capture:
    packets: list[tuple[float, bytes]] = field(default_factory=list)
    t: float = 1_764_100_000.0

    def add(self, frame: bytes, dt: float = 0.01) -> None:
        self.t += dt
        self.packets.append((self.t, frame))

    def pcapng(self) -> bytes:
        def block(t: int, body: bytes) -> bytes:
            body += b"\0" * (-len(body) % 4)
            n = len(body) + 12
            return struct.pack("<II", t, n) + body + struct.pack("<I", n)

        out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
        out += block(1, struct.pack("<HHI", 1, 0, 262144))
        for ts, frame in self.packets:
            us = int(ts * 1_000_000)
            out += block(6, struct.pack("<IIIII", 0, us >> 32, us & 0xFFFFFFFF, len(frame),
                                        len(frame)) + frame)
        return out

    def pcap(self) -> bytes:
        out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)
        for ts, frame in self.packets:
            out += struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(frame), len(frame)) + frame
        return out


# ----------------------------------------------------------------------------- the lab scenario

DEVICE, DEVICE6, RESOLVER = "192.168.1.20", "2001:db8:1::20", "192.168.1.1"
APP, APP6, LEGACY, OLD = "198.51.100.10", "2001:db8::10", "198.51.100.20", "198.51.100.30"
STUN_SRV, TURN_SRV, RELAYED = "198.51.100.40", "198.51.100.50", "198.51.100.50"
PEER, PUBLIC = "203.0.113.77", "203.0.113.10"
OTHER_SITE = "192.0.2.99"
SECRET_NAME = "news.example.org"  # out of scope: must never be stored
TURN_USER = "1764100000:user-42"


def _tcp_session(c: Capture, cl: str, cp: int, sv: str, sp: int, client_data: list[bytes],
                 server_data: list[bytes], retransmit_first: bool = False) -> None:
    cs, ss = 1000, 5000
    c.add(tcp(cl, cp, sv, sp, cs, 0, "S"))
    c.add(tcp(sv, sp, cl, cp, ss, cs + 1, "SA"), 0.03)
    c.add(tcp(cl, cp, sv, sp, cs + 1, ss + 1, "A"), 0.001)
    cs, ss = cs + 1, ss + 1
    for i, data in enumerate(client_data):
        c.add(tcp(cl, cp, sv, sp, cs, ss, "PA", data))
        if retransmit_first and i == 0:
            c.add(tcp(cl, cp, sv, sp, cs, ss, "PA", data), 0.2)  # same seq: retransmission
        cs += len(data)
        if i < len(server_data):
            c.add(tcp(sv, sp, cl, cp, ss, cs, "PA", server_data[i]), 0.03)
            ss += len(server_data[i])
    c.add(tcp(cl, cp, sv, sp, cs, ss, "FA"))
    c.add(tcp(sv, sp, cl, cp, ss, cs + 1, "FA"), 0.02)
    c.add(tcp(cl, cp, sv, sp, cs + 1, ss + 1, "A"), 0.001)


def lab_scenario() -> Capture:
    c = Capture()
    # DNS: the app over IPv4 and IPv6 (in scope), and an unrelated site (out of scope)
    c.add(udp(DEVICE, 53001, RESOLVER, 53, dns_query(1, "lab.strangertalk.test")))
    c.add(udp(RESOLVER, 53, DEVICE, 53001, dns_response(1, "lab.strangertalk.test", 1, [APP])))
    c.add(udp(DEVICE, 53002, RESOLVER, 53, dns_query(2, "lab.strangertalk.test", 28)))
    c.add(udp(RESOLVER, 53, DEVICE, 53002,
              dns_response(2, "lab.strangertalk.test", 28, [APP6])))
    c.add(udp(DEVICE, 53003, RESOLVER, 53, dns_query(3, SECRET_NAME)))
    c.add(udp(RESOLVER, 53, DEVICE, 53003, dns_response(3, SECRET_NAME, 1, [OTHER_SITE])))
    # HTTPS (TLS 1.3, h2) to the app, with one retransmission
    _tcp_session(c, DEVICE, 50001, APP, 443,
                 [tls_record(client_hello_body("lab.strangertalk.test", ["h2", "http/1.1"])),
                  b"\x17\x03\x03\x00\x20" + os.urandom(32)],
                 [server_hello(0x0304), b"\x17\x03\x03\x00\x40" + os.urandom(64)],
                 retransmit_first=True)
    # IPv6 connection attempt to the app (SYN only, no answer)
    c.add(tcp(DEVICE6, 50002, APP6, 443, 77, 0, "S"))
    # HTTP/3: a QUIC v1 Initial to the app
    c.add(udp(DEVICE, 50003, APP, 443,
              quic_initial(os.urandom(8), os.urandom(8), "lab.strangertalk.test", ["h3"])))
    # Plaintext HTTP to an in-scope legacy host
    req = b"GET /status?token=SECRETVALUE HTTP/1.1\r\nHost: legacy.strangertalk.test\r\n\r\n"
    _tcp_session(c, DEVICE, 50004, LEGACY, 80, [req],
                 [b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"])
    # TLS 1.0 negotiated by an old in-scope host (SNI names it)
    _tcp_session(c, DEVICE, 50005, OLD, 443,
                 [tls_record(client_hello_body("old.strangertalk.test", ["http/1.1"],
                                               versions=(0x0303, 0x0302, 0x0301)))],
                 [server_hello(0x0301)])
    # Out-of-scope HTTPS (SNI must not be stored)
    _tcp_session(c, DEVICE, 50006, OTHER_SITE, 443,
                 [tls_record(client_hello_body(SECRET_NAME, ["h2"]))], [server_hello(0x0304)])
    # STUN binding to the app's STUN server -> server-reflexive address
    tid = os.urandom(12)
    c.add(udp(DEVICE, 54321, STUN_SRV, 3478, stun(0x0001, tid, [])))
    c.add(udp(STUN_SRV, 3478, DEVICE, 54321,
              stun(0x0101, tid, [xor_mapped(PUBLIC, 54321, tid), (0x8022, b"lab-stun")])), 0.02)
    # TURN allocation: 401 challenge, then authenticated allocate with a REST-style username
    t1, t2 = os.urandom(12), os.urandom(12)
    c.add(udp(DEVICE, 54400, TURN_SRV, 3478, stun(0x0003, t1, [(0x0019, b"\x11\0\0\0")])))
    c.add(udp(TURN_SRV, 3478, DEVICE, 54400, stun(0x0113, t1, [
        (0x0009, b"\0\0\x04\x01Unauthorized"), (0x0014, b"strangertalk.test"),
        (0x0015, b"abcdef0123456789")])), 0.02)
    c.add(udp(DEVICE, 54400, TURN_SRV, 3478, stun(0x0003, t2, [
        (0x0019, b"\x11\0\0\0"), (0x0006, TURN_USER.encode()), (0x0014, b"strangertalk.test"),
        (0x0015, b"abcdef0123456789"), (0x0008, os.urandom(20))])))
    c.add(udp(TURN_SRV, 3478, DEVICE, 54400, stun(0x0103, t2, [
        xor_mapped(RELAYED, 49152, t2, 0x0016), xor_mapped(PUBLIC, 54400, t2),
        (0x000D, struct.pack("!I", 600)), (0x0008, os.urandom(20))])), 0.02)
    # ICE connectivity check, DTLS and RTP media directly with the remote participant
    t3 = os.urandom(12)
    c.add(udp(DEVICE, 54321, PEER, 50000, stun(0x0001, t3, [
        (0x0006, b"rUfr:lUfr"), (0x0024, struct.pack("!I", 1853824767)),
        (0x802A, os.urandom(8)), (0x0025, b""), (0x0008, os.urandom(20))])))
    c.add(udp(PEER, 50000, DEVICE, 54321, stun(0x0101, t3, [
        xor_mapped(PUBLIC, 54321, t3), (0x0008, os.urandom(20))])), 0.04)
    c.add(udp(DEVICE, 54321, PEER, 50000, dtls_client_hello()))
    for i in range(20):
        c.add(udp(DEVICE, 54321, PEER, 50000, rtp(100 + i, 960 * i, 0x11223344)), 0.02)
        c.add(udp(PEER, 50000, DEVICE, 54321, rtp(500 + i, 960 * i, 0x55667788)), 0.001)
    return c


def write(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    return path
