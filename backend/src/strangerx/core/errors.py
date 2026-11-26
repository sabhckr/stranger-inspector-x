"""Structured errors.

Every module failure is reported as an ``SixError`` with a stable ``code``, a
human message and an actionable ``hint``. The API turns them into JSON
problem responses; assessment tasks store them on the task row so failed
observations are never silently discarded.
"""

from __future__ import annotations

from typing import Any


class SixError(Exception):
    code = "internal_error"
    http_status = 500

    def __init__(self, message: str, *, hint: str | None = None, **details: Any) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint
        self.details = details

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "hint": self.hint,
            "details": self.details,
        }


class NotFound(SixError):
    code = "not_found"
    http_status = 404


class ValidationFailed(SixError):
    code = "validation_failed"
    http_status = 422


class Conflict(SixError):
    code = "conflict"
    http_status = 409


class ScopeViolation(SixError):
    """A collector tried to touch something no active authorization covers."""

    code = "scope_violation"
    http_status = 403


class IntrusivenessDenied(SixError):
    code = "intrusiveness_denied"
    http_status = 403


class CollectorError(SixError):
    """Network or protocol failure while collecting. Recorded, never swallowed."""

    code = "collector_error"
    http_status = 502


class EvidenceIntegrityError(SixError):
    code = "evidence_integrity_error"
    http_status = 500


class CaptureUnavailable(SixError):
    """TShark/dumpcap is missing or unusable. Nothing is simulated in its place."""

    code = "capture_unavailable"
    http_status = 503


class CapturePermissionDenied(SixError):
    code = "capture_permission_denied"
    http_status = 403
