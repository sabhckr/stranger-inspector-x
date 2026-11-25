"""Browser-extension pairing (operator side) and the extension's narrow, token-authenticated API.

The extension can do exactly four things: read its project's scope, open a capture session for
an in-scope origin, upload capture batches for that session, and end it. It cannot read
findings, evidence or anything else.
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from strangerx import __version__
from strangerx.api.deps import DB
from strangerx.core import audit
from strangerx.core.errors import NotFound, ScopeViolation, SixError, ValidationFailed
from strangerx.core.ids import new_id, utcnow
from strangerx.db.models import BrowserSession, Endpoint, ExtensionToken, Project, ScopeAuthorization
from strangerx.services import guard_for_project

TOKEN_PREFIX = "sixext_"  # noqa: S105 - a prefix, not a secret


class Unauthorized(SixError):
    code = "unauthorized"
    http_status = 401


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# ------------------------------------------------------------------ schemas


class TokenIn(BaseModel):
    project_id: str
    label: str = Field(min_length=1, max_length=100)
    endpoint_id: str | None = None


class TokenOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str
    endpoint_id: str | None
    label: str
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None


class TokenCreated(TokenOut):
    token: str = Field(description="Shown once. Paste it into the extension's options page.")


class BrowserSessionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str | None
    endpoint_id: str | None
    token_id: str | None
    source: str
    origin: str | None
    browser: str | None
    browser_version: str | None
    user_agent: str | None
    status: str
    counters: dict[str, Any]
    started_at: datetime
    ended_at: datetime | None


class SessionIn(BaseModel):
    origin: str = Field(max_length=300)
    browser: str | None = Field(default=None, max_length=100)
    browser_version: str | None = Field(default=None, max_length=50)
    user_agent: str | None = Field(default=None, max_length=500)


class CaptureEvent(BaseModel):
    t: str = Field(max_length=40)
    kind: str = Field(max_length=40)
    tab_url: str | None = Field(default=None, max_length=4000)
    data: dict[str, Any]


class BatchIn(BaseModel):
    seq: int = Field(ge=0)
    events: list[CaptureEvent] = Field(max_length=2000)


class EndIn(BaseModel):
    reason: Literal["stopped", "tab_closed", "out_of_scope", "error"] = "stopped"


# ------------------------------------------------------------------ operator routes

operator = APIRouter(prefix="/api", tags=["extension"])


@operator.post("/extension/tokens", response_model=TokenCreated, status_code=201)
def create_token(body: TokenIn, s: DB) -> TokenCreated:
    if s.get(Project, body.project_id) is None:
        raise NotFound(f"project {body.project_id} not found")
    if body.endpoint_id and s.get(Endpoint, body.endpoint_id) is None:
        raise NotFound(f"endpoint {body.endpoint_id} not found")
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    row = ExtensionToken(id=new_id("ext"), project_id=body.project_id,
                         endpoint_id=body.endpoint_id, label=body.label,
                         token_hash=hash_token(token))
    s.add(row)
    s.commit()
    audit.record(s, "operator", "extension.token_created", row.id, label=body.label,
                 project_id=body.project_id, endpoint_id=body.endpoint_id)
    return TokenCreated(**TokenOut.model_validate(row).model_dump(), token=token)


@operator.get("/extension/tokens", response_model=list[TokenOut])
def list_tokens(s: DB, project_id: str | None = None) -> list[ExtensionToken]:
    q = select(ExtensionToken).order_by(ExtensionToken.created_at.desc())
    if project_id:
        q = q.where(ExtensionToken.project_id == project_id)
    return list(s.scalars(q))


@operator.post("/extension/tokens/{token_id}/revoke", response_model=TokenOut)
def revoke_token(token_id: str, s: DB) -> ExtensionToken:
    row = s.get(ExtensionToken, token_id)
    if row is None:
        raise NotFound(f"token {token_id} not found")
    if row.revoked_at is None:
        row.revoked_at = utcnow()
        for bs in s.scalars(select(BrowserSession).where(BrowserSession.token_id == row.id,
                                                         BrowserSession.status == "active")):
            bs.status, bs.ended_at = "ended", utcnow()
        s.commit()
        audit.record(s, "operator", "extension.token_revoked", row.id)
    return row


@operator.get("/browser/sessions", response_model=list[BrowserSessionOut])
def list_browser_sessions(s: DB, project_id: str | None = None) -> list[BrowserSession]:
    q = select(BrowserSession).order_by(BrowserSession.started_at.desc()).limit(200)
    if project_id:
        q = q.where(BrowserSession.project_id == project_id)
    return list(s.scalars(q))


@operator.get("/browser/sessions/{session_id}", response_model=BrowserSessionOut)
def get_browser_session(session_id: str, s: DB) -> BrowserSession:
    bs = s.get(BrowserSession, session_id)
    if bs is None:
        raise NotFound(f"browser session {session_id} not found")
    return bs


# ------------------------------------------------------------------ extension routes (Bearer)

ext = APIRouter(prefix="/api/ext/v1", tags=["extension-client"])


def ext_token(s: DB, authorization: Annotated[str | None, Header()] = None) -> ExtensionToken:
    if not authorization or not authorization.startswith("Bearer "):
        raise Unauthorized("missing extension token",
                           hint="pair the extension: Devices → Browser extension → create token")
    token = authorization[7:].strip()
    if not token.startswith(TOKEN_PREFIX):
        raise Unauthorized("malformed extension token")
    row = s.scalar(select(ExtensionToken).where(ExtensionToken.token_hash == hash_token(token)))
    if row is None or row.revoked_at is not None:
        raise Unauthorized("extension token is unknown or revoked",
                           hint="create a new token in the dashboard")
    row.last_used_at = utcnow()
    s.commit()
    return row


TOKEN = Annotated[ExtensionToken, Depends(ext_token)]


def _scope_summary(s: Session, project_id: str) -> list[dict[str, Any]]:
    now = utcnow()
    out = []
    for a in s.scalars(select(ScopeAuthorization).where(
            ScopeAuthorization.project_id == project_id,
            ScopeAuthorization.revoked_at.is_(None))):
        if a.valid_until and a.valid_until < now:
            continue
        out.append({"authorization_id": a.id, "host_patterns": a.host_patterns,
                    "environment": a.environment, "valid_until": a.valid_until})
    return out


@ext.get("/hello")
def hello(tok: TOKEN, s: DB) -> dict[str, Any]:
    p = s.get(Project, tok.project_id)
    return {"controller_version": __version__, "token_label": tok.label,
            "project": {"id": p.id, "name": p.name} if p else None,
            "endpoint_id": tok.endpoint_id, "scope": _scope_summary(s, tok.project_id)}


@ext.post("/sessions", response_model=BrowserSessionOut, status_code=201)
def open_session(body: SessionIn, tok: TOKEN, s: DB) -> BrowserSession:
    from urllib.parse import urlsplit

    parts = urlsplit(body.origin)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValidationFailed("origin must be an http(s) origin")
    guard = guard_for_project(s, tok.project_id)
    if not guard.covers_host(parts.hostname):
        raise ScopeViolation(f"{parts.hostname} is not covered by an active authorization in "
                             "this project", hint="add a scope authorization in the dashboard")
    bs = BrowserSession(id=new_id("bs"), project_id=tok.project_id, token_id=tok.id,
                        endpoint_id=tok.endpoint_id, source="extension",
                        origin=f"{parts.scheme}://{parts.netloc}", browser=body.browser,
                        browser_version=body.browser_version, user_agent=body.user_agent,
                        allowlisted_domains=[parts.hostname], status="active", counters={})
    s.add(bs)
    s.commit()
    audit.record(s, f"extension:{tok.id}", "browser.session_started", bs.id, origin=bs.origin)
    return bs


def _own_session(s: Session, tok: ExtensionToken, session_id: str) -> BrowserSession:
    bs = s.get(BrowserSession, session_id)
    if bs is None or bs.token_id != tok.id:
        raise NotFound(f"browser session {session_id} not found")
    return bs


@ext.post("/sessions/{session_id}/batches")
def upload_batch(session_id: str, body: BatchIn, tok: TOKEN, s: DB,
                 request: Request) -> dict[str, Any]:
    bs = _own_session(s, tok, session_id)
    if bs.status != "active":
        raise ValidationFailed("session has ended", hint="start a new recording")
    rt = request.app.state.runtime
    guard = guard_for_project(s, tok.project_id)
    res = rt.browser.ingest(s, bs, guard, body.seq, [e.model_dump() for e in body.events])
    return res.to_dict()


@ext.post("/sessions/{session_id}/end", response_model=BrowserSessionOut)
def end_session(session_id: str, body: EndIn, tok: TOKEN, s: DB) -> BrowserSession:
    bs = _own_session(s, tok, session_id)
    if bs.status == "active":
        bs.status, bs.ended_at = "ended", utcnow()
        bs.counters = {**(bs.counters or {}), "end_reason": body.reason}
        s.commit()
        audit.record(s, f"extension:{tok.id}", "browser.session_ended", bs.id, reason=body.reason)
    return bs
