"""Identifiers and time helpers."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime


def new_id(prefix: str) -> str:
    """Return ``<prefix>_<26 hex chars>``, e.g. ``fnd_3f9a…``. Sortable enough for humans."""
    ts = int(datetime.now(UTC).timestamp() * 1000)
    return f"{prefix}_{ts:011x}{secrets.token_hex(8)}"


def utcnow() -> datetime:
    return datetime.now(UTC)
