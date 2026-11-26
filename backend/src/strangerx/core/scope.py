"""Scope enforcement.

``ScopeGuard`` is the single gate between collectors and the network. A
collector must call :meth:`ScopeGuard.require` for **every** URL it is about to
contact, including each redirect hop.

Host patterns
    * ``app.example.com`` — that host only
    * ``*.example.com`` — any sub-domain of example.com (not example.com itself)
    * IP literals match exactly
    Bare ``*``, ``*.*``, a wildcard on a public suffix-like single label
    (``*.com``) and embedded wildcards are rejected.

Intrusiveness ladder (lowest → highest)
    * ``passive``   — no traffic; analyse data already collected
    * ``safe``      — requests a normal browser would make (GET pages, HEAD)
    * ``active``    — non-destructive but unusual requests (CORS preflight with
                      a foreign Origin, malformed-but-harmless input)
    * ``intrusive`` — may change server state (account/session tests with test
                      accounts). Only allowed when the authorization's
                      environment is ``staging`` or ``lab``.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum
from urllib.parse import urlsplit

from strangerx.core.errors import IntrusivenessDenied, ScopeViolation, ValidationFailed
from strangerx.core.ids import utcnow


class Intrusiveness(IntEnum):
    passive = 0
    safe = 1
    active = 2
    intrusive = 3

    @classmethod
    def parse(cls, value: str) -> Intrusiveness:
        try:
            return cls[value]
        except KeyError as exc:
            raise ValidationFailed(
                f"unknown intrusiveness {value!r}",
                hint=f"use one of {', '.join(m.name for m in cls)}",
            ) from exc


ENVIRONMENTS = ("production", "staging", "lab")
ALLOWED_SCHEMES = ("http", "https", "ws", "wss", "stun", "stuns", "turn", "turns")
_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


def normalize_host_pattern(pattern: str) -> str:
    """Validate and lower-case a host pattern; raise ``ValidationFailed`` if too broad."""
    p = pattern.strip().lower().rstrip(".")
    if not p:
        raise ValidationFailed("empty host pattern")
    try:
        ipaddress.ip_address(p.strip("[]"))
        return p.strip("[]")
    except ValueError:
        pass
    base = p[2:] if p.startswith("*.") else p
    if "*" in base:
        raise ValidationFailed(
            f"host pattern {pattern!r} has an embedded or bare wildcard",
            hint="use an exact host or '*.domain.tld'",
        )
    labels = base.split(".")
    if not all(_LABEL.match(label) for label in labels):
        raise ValidationFailed(f"host pattern {pattern!r} is not a valid host name")
    if p.startswith("*.") and len(labels) < 2:
        raise ValidationFailed(
            f"host pattern {pattern!r} is too broad",
            hint="wildcards must sit under a registrable domain, e.g. '*.example.com'",
        )
    return p


def host_matches(pattern: str, host: str) -> bool:
    host = host.lower().rstrip(".").strip("[]")
    if pattern.startswith("*."):
        return host.endswith(pattern[1:]) and host != pattern[2:]
    return host == pattern


@dataclass(frozen=True)
class ScopeRule:
    authorization_id: str
    host_patterns: tuple[str, ...]
    environment: str
    max_intrusiveness: Intrusiveness
    schemes: tuple[str, ...] = ALLOWED_SCHEMES
    ports: tuple[int, ...] = ()  # empty = any port
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    revoked: bool = False

    def is_active(self, now: datetime) -> bool:
        if self.revoked:
            return False
        if self.valid_from and now < _aware(self.valid_from):
            return False
        return not (self.valid_until and now > _aware(self.valid_until))


def _aware(dt: datetime) -> datetime:
    from datetime import UTC

    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    url: str
    reason: str
    authorization_id: str | None = None


@dataclass
class ScopeGuard:
    rules: list[ScopeRule] = field(default_factory=list)

    @classmethod
    def from_rules(cls, rules: Iterable[ScopeRule]) -> ScopeGuard:
        return cls(list(rules))

    def evaluate(self, url: str, intrusiveness: Intrusiveness = Intrusiveness.safe) -> ScopeDecision:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        host = parts.hostname
        if scheme not in ALLOWED_SCHEMES or not host:
            return ScopeDecision(False, url, f"unsupported or missing scheme/host in {url!r}")
        try:
            port = parts.port
        except ValueError:
            return ScopeDecision(False, url, "invalid port")
        now = utcnow()
        host_hit = False
        for rule in self.rules:
            if not rule.is_active(now):
                continue
            if not any(host_matches(p, host) for p in rule.host_patterns):
                continue
            host_hit = True
            if scheme not in rule.schemes:
                continue
            if rule.ports and (port or _default_port(scheme)) not in rule.ports:
                continue
            if intrusiveness > rule.max_intrusiveness:
                continue
            if intrusiveness >= Intrusiveness.intrusive and rule.environment == "production":
                continue
            return ScopeDecision(True, url, "covered", rule.authorization_id)
        if host_hit:
            return ScopeDecision(
                False,
                url,
                f"host {host} is authorized but not for scheme/port/intrusiveness "
                f"'{intrusiveness.name}'",
            )
        return ScopeDecision(False, url, f"host {host} is not covered by any active authorization")

    def covers_host(self, host: str) -> bool:
        """True if any active authorization names this host (any scheme/level).

        Used for passive observation (browser capture), where SIX sends nothing itself and
        only needs to know that the page being observed is in scope.
        """
        if not host:
            return False
        now = utcnow()
        return any(rule.is_active(now) and any(host_matches(p, host) for p in rule.host_patterns)
                   for rule in self.rules)

    def host_ports(self, host: str) -> tuple[int, ...] | None:
        """Ports the active authorizations allow for this host; ``None`` = any port.

        Used for packet capture: a capture of a host authorized only for some ports records only
        those ports, so other services on the same address (e.g. loopback) stay out.
        """
        now = utcnow()
        ports: set[int] = set()
        hit = False
        for rule in self.rules:
            if not (rule.is_active(now) and any(host_matches(p, host) for p in rule.host_patterns)):
                continue
            hit = True
            if not rule.ports:
                return None
            ports.update(rule.ports)
        return tuple(sorted(ports)) if hit else ()

    def require(self, url: str, intrusiveness: Intrusiveness = Intrusiveness.safe) -> ScopeDecision:
        decision = self.evaluate(url, intrusiveness)
        if decision.allowed:
            return decision
        if "intrusiveness" in decision.reason:
            raise IntrusivenessDenied(
                decision.reason,
                hint="add an authorization with a higher max_intrusiveness "
                "(intrusive tests require a staging or lab environment)",
                url=url,
            )
        raise ScopeViolation(
            decision.reason,
            hint="add a scope authorization for this host to the project, or remove it from the assessment",
            url=url,
        )


def _default_port(scheme: str) -> int:
    return {"http": 80, "ws": 80, "https": 443, "wss": 443, "stun": 3478, "turn": 3478,
            "stuns": 5349, "turns": 5349}.get(scheme, 0)
