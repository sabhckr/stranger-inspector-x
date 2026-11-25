"""SDP (RFC 8866 / JSEP) metadata parser. Credentials (ice-pwd, crypto keys) are redacted."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from strangerx.analyzers.webrtc.candidates import Candidate, classify_address, parse_candidate_line


@dataclass
class MediaSection:
    kind: str
    port: int | None
    proto: str
    mid: str | None = None
    direction: str | None = None
    codecs: list[str] = field(default_factory=list)
    connection_address: str | None = None
    setup: str | None = None
    has_sdes_crypto: bool = False


@dataclass
class ParsedSdp:
    side: str
    origin_address: str | None = None
    fingerprints: list[str] = field(default_factory=list)  # hash algorithms only
    bundle: list[str] = field(default_factory=list)
    ice_lite: bool = False
    media: list[MediaSection] = field(default_factory=list)
    candidates: list[Candidate] = field(default_factory=list)
    session_connection_address: str | None = None
    redacted_lines: int = 0
    parse_errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "side": self.side, "origin_address": self.origin_address,
            "fingerprint_algorithms": self.fingerprints, "bundle": self.bundle,
            "ice_lite": self.ice_lite,
            "media": [m.__dict__ for m in self.media],
            "candidates": [c.to_dict() for c in self.candidates],
            "session_connection_address": self.session_connection_address,
            "redacted_lines": self.redacted_lines, "parse_errors": self.parse_errors,
        }


def parse_sdp(text: str, side: str) -> ParsedSdp:
    sdp = ParsedSdp(side=side)
    current: MediaSection | None = None
    for n, raw in enumerate(text.replace("\r\n", "\n").split("\n"), 1):
        line = raw.strip()
        if len(line) < 2 or line[1] != "=":
            if line:
                sdp.parse_errors.append(f"line {n}: not an SDP line")
            continue
        t, v = line[0], line[2:]
        if t == "o":
            parts = v.split()
            sdp.origin_address = parts[5] if len(parts) >= 6 else None
        elif t == "m":
            parts = v.split()
            port = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
            current = MediaSection(kind=parts[0] if parts else "?", port=port,
                                   proto=parts[2] if len(parts) > 2 else "")
            sdp.media.append(current)
        elif t == "c":
            parts = v.split()
            addr = parts[2].split("/")[0] if len(parts) >= 3 else None
            if current:
                current.connection_address = addr
            else:
                sdp.session_connection_address = addr
        elif t == "a":
            name, _, val = v.partition(":")
            low = name.lower()
            if low in ("ice-pwd", "ice-ufrag", "crypto", "key"):
                sdp.redacted_lines += 1
                if low == "crypto" and current:
                    current.has_sdes_crypto = True
            elif low == "candidate":
                c = parse_candidate_line(line, side)
                if c:
                    sdp.candidates.append(c)
                else:
                    sdp.parse_errors.append(f"line {n}: unparseable candidate")
            elif low == "fingerprint":
                sdp.fingerprints.append(val.split()[0].lower() if val else "?")
            elif low == "group" and val.upper().startswith("BUNDLE"):
                sdp.bundle = val.split()[1:]
            elif low == "ice-lite":
                sdp.ice_lite = True
            elif current is not None:
                if low == "mid":
                    current.mid = val
                elif low in ("sendrecv", "sendonly", "recvonly", "inactive"):
                    current.direction = low
                elif low == "rtpmap":
                    codec = val.split(" ", 1)[1] if " " in val else val
                    current.codecs.append(codec)
                elif low == "setup":
                    current.setup = val
    return sdp


def connection_address_class(addr: str | None) -> str:
    return classify_address(addr)


def redact_sdp(text: str) -> str:
    """Remove ICE credentials and SDES keys before the SDP is stored as evidence."""
    out = []
    for line in text.replace("\r\n", "\n").split("\n"):
        low = line.strip().lower()
        for prefix in ("a=ice-pwd:", "a=ice-ufrag:", "a=crypto:", "a=key:"):
            if low.startswith(prefix):
                line = line.strip()[: len(prefix)] + f"[REDACTED:len={len(line.strip()) - len(prefix)}]"
                break
        out.append(line)
    return "\n".join(out)
