"""Shared analyzer types. Analyzers are pure: input data in, observations out."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

ObservationStatus = Literal["pass", "weak", "missing", "fail", "info", "exposure"]

# Who can see a piece of information (privacy engine vocabulary).
VISIBILITY = (
    "local_device",        # only the device that collected it
    "remote_peer",         # the other WebRTC participant
    "application_server",  # the target's web/API/signaling servers
    "stun_turn",           # STUN/TURN infrastructure
    "network_path",        # ISPs and on-path observers (metadata only)
    "third_party",         # other origins contacted by the page
)


@dataclass
class HttpExchange:
    """Metadata of one HTTP response as collected (values already redacted where needed)."""

    url: str
    status: int
    headers: list[tuple[str, str]]
    http_version: str = "HTTP/1.1"
    body: bytes = b""
    body_truncated: bool = False
    content_type: str = ""
    evidence_id: str | None = None

    def header(self, name: str) -> str | None:
        low = name.lower()
        for k, v in self.headers:
            if k.lower() == low:
                return v
        return None

    def header_all(self, name: str) -> list[str]:
        low = name.lower()
        return [v for k, v in self.headers if k.lower() == low]

    @property
    def is_https(self) -> bool:
        return self.url.lower().startswith("https://")

    @property
    def is_html(self) -> bool:
        ct = (self.content_type or self.header("content-type") or "").lower()
        return "text/html" in ct or "application/xhtml" in ct


@dataclass
class Obs:
    analyzer: str
    category: str
    key: str
    status: ObservationStatus
    asset: str
    detail: str
    data: dict[str, Any] = field(default_factory=dict)
    visibility: list[str] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    observed_by: str | None = None
