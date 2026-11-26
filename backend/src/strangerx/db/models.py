"""SQLAlchemy models.

The schema is created and evolved only through Alembic migrations
(``strangerx/db/migrations``). ``evidence`` and ``audit_log`` are append-only:
an ORM guard below rejects updates/deletes, and migration triggers reject them
for raw SQL.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    event,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship
from sqlalchemy.types import TypeDecorator

from strangerx.core.ids import utcnow


class UTCDateTime(TypeDecorator[datetime]):
    """Timezone-aware UTC datetimes on every backend (SQLite drops tzinfo on read)."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, _dialect: Any) -> datetime | None:
        if value is not None and value.tzinfo is not None:
            value = value.astimezone(UTC)
        return value

    def process_result_value(self, value: datetime | None, _dialect: Any) -> datetime | None:
        if value is not None and value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value


class Base(DeclarativeBase):
    type_annotation_map = {dict[str, Any]: JSON, list[Any]: JSON}


def _ts() -> Mapped[datetime]:
    return mapped_column(UTCDateTime(), default=utcnow, nullable=False)


# --------------------------------------------------------------------------- projects & scope


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = _ts()
    archived: Mapped[bool] = mapped_column(Boolean, default=False)

    targets: Mapped[list[Target]] = relationship(back_populates="project")
    authorizations: Mapped[list[ScopeAuthorization]] = relationship(back_populates="project")


class Target(Base):
    __tablename__ = "targets"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    base_url: Mapped[str] = mapped_column(String(2048))
    # web_app | api | signaling | stun | turn
    kind: Mapped[str] = mapped_column(String(20), default="web_app")
    created_at: Mapped[datetime] = _ts()

    project: Mapped[Project] = relationship(back_populates="targets")


class ScopeAuthorization(Base):
    """What the operator is allowed to test. Revoked, never deleted."""

    __tablename__ = "scope_authorizations"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"), index=True)
    host_patterns: Mapped[list[Any]] = mapped_column(JSON)
    schemes: Mapped[list[Any]] = mapped_column(JSON)
    ports: Mapped[list[Any]] = mapped_column(JSON, default=list)
    environment: Mapped[str] = mapped_column(String(20))  # production | staging | lab
    max_intrusiveness: Mapped[str] = mapped_column(String(20))
    authorized_by: Mapped[str] = mapped_column(String(200))
    statement: Mapped[str] = mapped_column(Text)
    valid_from: Mapped[datetime | None] = mapped_column(UTCDateTime())
    valid_until: Mapped[datetime | None] = mapped_column(UTCDateTime())
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    created_at: Mapped[datetime] = _ts()

    project: Mapped[Project] = relationship(back_populates="authorizations")


# --------------------------------------------------------------------------- assessments


class Assessment(Base):
    __tablename__ = "assessments"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    # created | running | completed | completed_with_errors | failed | cancelled
    status: Mapped[str] = mapped_column(String(30), default="created", index=True)
    modules: Mapped[list[Any]] = mapped_column(JSON)
    target_ids: Mapped[list[Any]] = mapped_column(JSON)
    created_at: Mapped[datetime] = _ts()
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime())

    tasks: Mapped[list[AssessmentTask]] = relationship(back_populates="assessment")


class AssessmentTask(Base):
    __tablename__ = "assessment_tasks"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id"), index=True)
    module: Mapped[str] = mapped_column(String(60))
    target_id: Mapped[str | None] = mapped_column(ForeignKey("targets.id"))
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending|running|ok|failed
    error: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    summary: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime())

    assessment: Mapped[Assessment] = relationship(back_populates="tasks")


# --------------------------------------------------------------------------- endpoints & agents


class Endpoint(Base):
    """A physical test device (Device A, Device B, …)."""

    __tablename__ = "endpoints"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    project_id: Mapped[str | None] = mapped_column(ForeignKey("projects.id"), index=True)
    label: Mapped[str] = mapped_column(String(100))
    os: Mapped[str | None] = mapped_column(String(200))
    consent_recorded_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    created_at: Mapped[datetime] = _ts()


class Agent(Base):
    """A paired endpoint agent. It authenticates by signing a per-connection challenge with an
    Ed25519 key generated on the device; only the public key is stored here."""

    __tablename__ = "agents"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    endpoint_id: Mapped[str] = mapped_column(ForeignKey("endpoints.id"), index=True)
    # Unused since migration 0003 (key-based auth); kept nullable for compatibility.
    credential_hash: Mapped[str | None] = mapped_column(String(128))
    fingerprint: Mapped[str] = mapped_column(String(128))  # sha256 of the public key
    status: Mapped[str] = mapped_column(String(20), default="paired")  # paired|revoked|replaced
    last_seen_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    paired_at: Mapped[datetime] = _ts()
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    # Added in migration 0003 (agents & pairing)
    project_id: Mapped[str | None] = mapped_column(ForeignKey("projects.id"), index=True)
    public_key: Mapped[str | None] = mapped_column(String(100))  # base64 raw Ed25519
    hostname: Mapped[str | None] = mapped_column(String(255))
    platform: Mapped[str | None] = mapped_column(String(100))
    os_version: Mapped[str | None] = mapped_column(String(200))
    agent_version: Mapped[str | None] = mapped_column(String(40))
    capabilities: Mapped[list[Any]] = mapped_column(JSON, default=list)
    consent: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    last_ip: Mapped[str | None] = mapped_column(String(64))


class EnrollmentCode(Base):
    """Single-use, short-lived pairing code. Only its SHA-256 is stored."""

    __tablename__ = "enrollment_codes"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    code_hash: Mapped[str] = mapped_column(String(128), unique=True)
    endpoint_label: Mapped[str] = mapped_column(String(100))
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    created_at: Mapped[datetime] = _ts()
    # Added in migration 0003
    project_id: Mapped[str | None] = mapped_column(ForeignKey("projects.id"), index=True)
    endpoint_id: Mapped[str | None] = mapped_column(ForeignKey("endpoints.id"))
    agent_id: Mapped[str | None] = mapped_column(ForeignKey("agents.id"))
    cancelled_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class AgentJob(Base):
    """One documented diagnostic operation requested from an agent."""

    __tablename__ = "agent_jobs"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id"), index=True)
    endpoint_id: Mapped[str] = mapped_column(ForeignKey("endpoints.id"), index=True)
    project_id: Mapped[str | None] = mapped_column(ForeignKey("projects.id"))
    op: Mapped[str] = mapped_column(String(40))
    params: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    # queued | sent | done | failed | expired | cancelled
    status: Mapped[str] = mapped_column(String(20), default="queued")
    requested_by: Mapped[str] = mapped_column(String(100), default="operator")
    created_at: Mapped[datetime] = _ts()
    sent_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    result: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    error: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    evidence_id: Mapped[str | None] = mapped_column(String(80), ForeignKey("evidence.id"))


class NetworkInterface(Base):
    __tablename__ = "network_interfaces"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    endpoint_id: Mapped[str] = mapped_column(ForeignKey("endpoints.id"), index=True)
    name: Mapped[str] = mapped_column(String(100))
    addresses: Mapped[list[Any]] = mapped_column(JSON, default=list)
    mac_redacted: Mapped[str | None] = mapped_column(String(40))
    is_up: Mapped[bool] = mapped_column(Boolean, default=True)
    observed_at: Mapped[datetime] = _ts()


class BrowserSession(Base):
    __tablename__ = "browser_sessions"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    assessment_id: Mapped[str | None] = mapped_column(ForeignKey("assessments.id"), index=True)
    endpoint_id: Mapped[str | None] = mapped_column(ForeignKey("endpoints.id"))
    source: Mapped[str] = mapped_column(String(20))  # extension | playwright | import
    browser: Mapped[str | None] = mapped_column(String(100))
    browser_version: Mapped[str | None] = mapped_column(String(50))
    allowlisted_domains: Mapped[list[Any]] = mapped_column(JSON, default=list)
    started_at: Mapped[datetime] = _ts()
    ended_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    # Added in migration 0002 (browser extension capture)
    project_id: Mapped[str | None] = mapped_column(ForeignKey("projects.id"), index=True)
    token_id: Mapped[str | None] = mapped_column(ForeignKey("extension_tokens.id"))
    origin: Mapped[str | None] = mapped_column(String(300))
    user_agent: Mapped[str | None] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(20), default="active")  # active | ended
    counters: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    last_batch_seq: Mapped[int] = mapped_column(Integer, default=-1)


class ExtensionToken(Base):
    """Credential for one paired browser extension. Only the SHA-256 of the token is stored."""

    __tablename__ = "extension_tokens"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"), index=True)
    endpoint_id: Mapped[str | None] = mapped_column(ForeignKey("endpoints.id"))
    label: Mapped[str] = mapped_column(String(100))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = _ts()
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class Capture(Base):
    """One packet capture: live (controller or agent) or an imported PCAP/PCAPNG file.

    The original file is immutable evidence; everything else here is derived metadata.
    """

    __tablename__ = "captures"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    project_id: Mapped[str | None] = mapped_column(ForeignKey("projects.id"), index=True)
    assessment_id: Mapped[str | None] = mapped_column(ForeignKey("assessments.id"), index=True)
    endpoint_id: Mapped[str | None] = mapped_column(ForeignKey("endpoints.id"))
    source: Mapped[str] = mapped_column(String(20), default="live")  # live | import | agent
    label: Mapped[str | None] = mapped_column(String(200))
    interface: Mapped[str | None] = mapped_column(String(100))
    capture_filter: Mapped[str | None] = mapped_column(String(2000))
    # What the operator asked for (hosts, DNS/STUN opt-ins, WebRTC session) and the limits.
    request: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    # starting | running | stopping | stopped | imported | interrupted | failed
    status: Mapped[str] = mapped_column(String(20))
    # pending | running | done | failed | unavailable
    analysis_status: Mapped[str] = mapped_column(String(20), default="pending")
    evidence_id: Mapped[str | None] = mapped_column(ForeignKey("evidence.id"))
    file_info: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    packet_count: Mapped[int | None] = mapped_column(Integer)
    byte_count: Mapped[int | None] = mapped_column(Integer)
    summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    error: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    requested_by: Mapped[str] = mapped_column(String(100), default="operator")
    started_at: Mapped[datetime] = _ts()
    stopped_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class CaptureFlow(Base):
    """A transport conversation in a capture that is attributable to the assessment.

    Flows that are neither in scope nor tied to a WebRTC session are not stored, only counted.
    """

    __tablename__ = "capture_flows"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    capture_id: Mapped[str] = mapped_column(ForeignKey("captures.id"), index=True)
    transport: Mapped[str] = mapped_column(String(10))  # tcp | udp
    client: Mapped[str] = mapped_column(String(64))
    client_port: Mapped[int | None] = mapped_column(Integer)
    server: Mapped[str] = mapped_column(String(64))
    server_port: Mapped[int | None] = mapped_column(Integer)
    app_protocol: Mapped[str] = mapped_column(String(30))
    # in_scope | webrtc_session | webrtc_unattributed
    attribution: Mapped[str] = mapped_column(String(30))
    scope_host: Mapped[str | None] = mapped_column(String(255))
    packets: Mapped[int] = mapped_column(Integer)
    bytes: Mapped[int] = mapped_column(Integer)
    first_ts: Mapped[datetime] = mapped_column(UTCDateTime())
    last_ts: Mapped[datetime] = mapped_column(UTCDateTime())
    meta: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class Packet(Base):
    """Packet *metadata* summary. Payloads stay in the immutable capture file."""

    __tablename__ = "packets"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    capture_id: Mapped[str] = mapped_column(ForeignKey("captures.id"), index=True)
    flow_id: Mapped[str | None] = mapped_column(String(40), index=True)
    frame_no: Mapped[int] = mapped_column(Integer)
    ts: Mapped[datetime] = mapped_column(UTCDateTime())
    protocol: Mapped[str] = mapped_column(String(30))
    src: Mapped[str | None] = mapped_column(String(64))
    dst: Mapped[str | None] = mapped_column(String(64))
    length: Mapped[int] = mapped_column(Integer)
    info: Mapped[dict[str, Any] | None] = mapped_column(JSON)


# --------------------------------------------------------------------------- events


class Event(Base):
    __tablename__ = "events"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    ts: Mapped[datetime] = _ts()
    assessment_id: Mapped[str | None] = mapped_column(ForeignKey("assessments.id"))
    endpoint_id: Mapped[str | None] = mapped_column(String(40))
    channel: Mapped[str] = mapped_column(String(20), default="telemetry")  # telemetry|finding
    kind: Mapped[str] = mapped_column(String(60))
    severity: Mapped[str] = mapped_column(String(10), default="info")
    summary: Mapped[str] = mapped_column(String(500))
    data: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    evidence_ids: Mapped[list[Any]] = mapped_column(JSON, default=list)

    __table_args__ = (
        Index("ix_events_assessment_ts", "assessment_id", "ts"),
        Index("ix_events_kind", "kind"),
    )


# --------------------------------------------------------------------------- webrtc


class WebRTCSession(Base):
    __tablename__ = "webrtc_sessions"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    assessment_id: Mapped[str | None] = mapped_column(ForeignKey("assessments.id"), index=True)
    endpoint_id: Mapped[str | None] = mapped_column(String(40))
    source: Mapped[str] = mapped_column(String(30))  # getstats_import | extension | playwright
    label: Mapped[str | None] = mapped_column(String(200))
    selected_pair_id: Mapped[str | None] = mapped_column(String(100))
    summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    evidence_id: Mapped[str | None] = mapped_column(ForeignKey("evidence.id"))
    created_at: Mapped[datetime] = _ts()


class IceCandidate(Base):
    __tablename__ = "ice_candidates"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("webrtc_sessions.id"), index=True)
    stats_id: Mapped[str | None] = mapped_column(String(100))
    side: Mapped[str] = mapped_column(String(10))  # local | remote
    candidate_type: Mapped[str] = mapped_column(String(10))  # host|srflx|prflx|relay
    protocol: Mapped[str | None] = mapped_column(String(10))
    address: Mapped[str | None] = mapped_column(String(100))
    address_class: Mapped[str] = mapped_column(String(20))  # public|private|mdns|loopback|...
    port: Mapped[int | None] = mapped_column(Integer)
    relay_protocol: Mapped[str | None] = mapped_column(String(10))
    network_type: Mapped[str | None] = mapped_column(String(20))
    # Who could see this candidate (see docs/ARCHITECTURE.md §WebRTC visibility)
    visible_to: Mapped[list[Any]] = mapped_column(JSON, default=list)


class CandidatePair(Base):
    __tablename__ = "candidate_pairs"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("webrtc_sessions.id"), index=True)
    stats_id: Mapped[str] = mapped_column(String(100))
    local_candidate_stats_id: Mapped[str | None] = mapped_column(String(100))
    remote_candidate_stats_id: Mapped[str | None] = mapped_column(String(100))
    state: Mapped[str | None] = mapped_column(String(20))
    nominated: Mapped[bool | None] = mapped_column(Boolean)
    selected: Mapped[bool] = mapped_column(Boolean, default=False)
    current_rtt: Mapped[float | None] = mapped_column(Float)
    bytes_sent: Mapped[int | None] = mapped_column(Integer)
    bytes_received: Mapped[int | None] = mapped_column(Integer)


# --------------------------------------------------------------------------- observations & findings


class ApiObservation(Base):
    __tablename__ = "api_observations"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    assessment_id: Mapped[str | None] = mapped_column(ForeignKey("assessments.id"), index=True)
    method: Mapped[str] = mapped_column(String(10))
    url: Mapped[str] = mapped_column(String(2048))
    status_code: Mapped[int | None] = mapped_column(Integer)
    request_meta: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    response_meta: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    evidence_id: Mapped[str | None] = mapped_column(ForeignKey("evidence.id"))
    observed_at: Mapped[datetime] = _ts()


class Observation(Base):
    """Deterministic analyzer output. Not a finding."""

    __tablename__ = "observations"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    assessment_id: Mapped[str | None] = mapped_column(ForeignKey("assessments.id"), index=True)
    analyzer: Mapped[str] = mapped_column(String(60))
    category: Mapped[str] = mapped_column(String(40))  # http_security|privacy|webrtc|network|tls
    key: Mapped[str] = mapped_column(String(120))
    status: Mapped[str] = mapped_column(String(20))  # pass|weak|missing|fail|info|exposure
    asset: Mapped[str] = mapped_column(String(2048))
    detail: Mapped[str] = mapped_column(Text)
    data: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    observed_by: Mapped[str | None] = mapped_column(String(40))
    visibility: Mapped[list[Any]] = mapped_column(JSON, default=list)
    evidence_ids: Mapped[list[Any]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = _ts()


class FindingEvidence(Base):
    __tablename__ = "finding_evidence"
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id"), primary_key=True)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"), primary_key=True)


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"), index=True)
    assessment_id: Mapped[str | None] = mapped_column(ForeignKey("assessments.id"), index=True)
    rule_id: Mapped[str] = mapped_column(String(80))
    # A stable fingerprint so the same issue on the same asset is not duplicated.
    dedup_key: Mapped[str] = mapped_column(String(128), index=True)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text)
    category: Mapped[str] = mapped_column(String(40))
    severity: Mapped[str] = mapped_column(String(10), index=True)
    confidence: Mapped[str] = mapped_column(String(10))
    # potential | needs_verification | confirmed | false_positive | accepted_risk
    status: Mapped[str] = mapped_column(String(30), index=True)
    affected_asset: Mapped[str] = mapped_column(String(2048))
    discovery_method: Mapped[str] = mapped_column(String(60))
    expected: Mapped[str] = mapped_column(Text, default="")
    observed: Mapped[str] = mapped_column(Text, default="")
    reproduction: Mapped[str] = mapped_column(Text)
    impact: Mapped[str] = mapped_column(Text)
    remediation: Mapped[str] = mapped_column(Text)
    false_positive_notes: Mapped[str] = mapped_column(Text)
    references: Mapped[list[Any]] = mapped_column(JSON, default=list)
    observation_ids: Mapped[list[Any]] = mapped_column(JSON, default=list)
    endpoint_id: Mapped[str | None] = mapped_column(String(40))
    created_at: Mapped[datetime] = _ts()
    updated_at: Mapped[datetime] = _ts()

    evidence: Mapped[list[Evidence]] = relationship(secondary="finding_evidence")


class VerificationRecord(Base):
    __tablename__ = "verification_records"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id"), index=True)
    method: Mapped[str] = mapped_column(String(60))  # manual_review|re_observation|controlled_test
    result: Mapped[str] = mapped_column(String(20))  # confirmed|false_positive|inconclusive
    actor: Mapped[str] = mapped_column(String(100))
    notes: Mapped[str] = mapped_column(Text, default="")
    evidence_ids: Mapped[list[Any]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = _ts()


# --------------------------------------------------------------------------- evidence, reports, audit


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    size: Mapped[int] = mapped_column(Integer)
    media_type: Mapped[str] = mapped_column(String(100))
    kind: Mapped[str] = mapped_column(String(40))  # http_exchange|getstats|sdp|pcap|har|...
    source: Mapped[str] = mapped_column(String(60))  # collector or import name
    description: Mapped[str] = mapped_column(String(500), default="")
    encrypted: Mapped[bool] = mapped_column(Boolean, default=False)
    project_id: Mapped[str | None] = mapped_column(ForeignKey("projects.id"), index=True)
    assessment_id: Mapped[str | None] = mapped_column(ForeignKey("assessments.id"), index=True)
    endpoint_id: Mapped[str | None] = mapped_column(String(40))
    captured_at: Mapped[datetime] = _ts()


class Report(Base):
    __tablename__ = "reports"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"), index=True)
    assessment_id: Mapped[str | None] = mapped_column(ForeignKey("assessments.id"))
    format: Mapped[str] = mapped_column(String(10))  # html|pdf|json
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"))
    created_at: Mapped[datetime] = _ts()


class AuditLog(Base):
    __tablename__ = "audit_log"
    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = _ts()
    actor: Mapped[str] = mapped_column(String(100))
    action: Mapped[str] = mapped_column(String(100))
    subject: Mapped[str | None] = mapped_column(String(200))
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64), unique=True)
    hash: Mapped[str] = mapped_column(String(64), unique=True)


APPEND_ONLY = (Evidence, AuditLog)


@event.listens_for(Session, "before_flush")
def _reject_append_only_mutation(session: Session, _ctx: Any, _instances: Any) -> None:
    for obj in list(session.dirty) + list(session.deleted):
        if isinstance(obj, APPEND_ONLY) and (obj in session.deleted or session.is_modified(obj)):
            raise PermissionError(f"{type(obj).__tablename__} rows are append-only")
