"""API request/response contracts."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, field_validator

from strangerx.core.scope import ALLOWED_SCHEMES, normalize_host_pattern


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = ""


class ProjectOut(ORM):
    id: str
    name: str
    description: str
    created_at: datetime
    archived: bool


TargetKind = Literal["web_app", "api", "signaling", "stun", "turn"]


class TargetIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    base_url: HttpUrl
    kind: TargetKind = "web_app"


class TargetOut(ORM):
    id: str
    project_id: str
    name: str
    base_url: str
    kind: str
    created_at: datetime


class AuthorizationIn(BaseModel):
    host_patterns: list[str] = Field(min_length=1, max_length=50)
    schemes: list[str] = ["https", "wss"]
    ports: list[int] = []
    environment: Literal["production", "staging", "lab"]
    max_intrusiveness: Literal["passive", "safe", "active", "intrusive"] = "safe"
    authorized_by: str = Field(min_length=1, max_length=200)
    statement: str = Field(min_length=10, max_length=4000,
                           description="Who authorized testing and on what basis")
    valid_from: datetime | None = None
    valid_until: datetime | None = None

    @field_validator("host_patterns")
    @classmethod
    def _hosts(cls, v: list[str]) -> list[str]:
        return [normalize_host_pattern(p) for p in v]

    @field_validator("schemes")
    @classmethod
    def _schemes(cls, v: list[str]) -> list[str]:
        bad = [s for s in v if s not in ALLOWED_SCHEMES]
        if bad or not v:
            raise ValueError(f"schemes must be a non-empty subset of {ALLOWED_SCHEMES}")
        return v


class AuthorizationOut(ORM):
    id: str
    project_id: str
    host_patterns: list[str]
    schemes: list[str]
    ports: list[int]
    environment: str
    max_intrusiveness: str
    authorized_by: str
    statement: str
    valid_from: datetime | None
    valid_until: datetime | None
    revoked_at: datetime | None
    created_at: datetime


class ScopeEvalIn(BaseModel):
    url: str
    intrusiveness: Literal["passive", "safe", "active", "intrusive"] = "safe"


class AssessmentIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    modules: list[str] = Field(min_length=1)
    target_ids: list[str] = Field(min_length=1)


class TaskOut(ORM):
    id: str
    module: str
    target_id: str | None
    status: str
    error: dict[str, Any] | None
    summary: dict[str, Any] | None
    started_at: datetime | None
    finished_at: datetime | None


class AssessmentOut(ORM):
    id: str
    project_id: str
    name: str
    status: str
    modules: list[str]
    target_ids: list[str]
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    tasks: list[TaskOut] = []


class EvidenceOut(ORM):
    id: str
    sha256: str
    size: int
    media_type: str
    kind: str
    source: str
    description: str
    encrypted: bool
    project_id: str | None
    assessment_id: str | None
    endpoint_id: str | None
    captured_at: datetime


class ObservationOut(ORM):
    id: str
    assessment_id: str | None
    analyzer: str
    category: str
    key: str
    status: str
    asset: str
    detail: str
    data: dict[str, Any]
    observed_by: str | None
    visibility: list[str]
    evidence_ids: list[str]
    created_at: datetime


class VerificationOut(ORM):
    id: str
    method: str
    result: str
    actor: str
    notes: str
    evidence_ids: list[str]
    created_at: datetime


class FindingOut(ORM):
    id: str
    project_id: str
    assessment_id: str | None
    rule_id: str
    title: str
    description: str
    category: str
    severity: str
    confidence: str
    status: str
    affected_asset: str
    discovery_method: str
    expected: str
    observed: str
    reproduction: str
    impact: str
    remediation: str
    false_positive_notes: str
    references: list[str]
    observation_ids: list[str]
    endpoint_id: str | None
    created_at: datetime
    updated_at: datetime
    evidence_ids: list[str] = []


class FindingDetail(FindingOut):
    evidence: list[EvidenceOut] = []
    observations: list[ObservationOut] = []
    verifications: list[VerificationOut] = []


class VerificationIn(BaseModel):
    method: Literal["manual_review", "re_observation", "controlled_test", "cross_device"]
    result: Literal["confirmed", "false_positive", "inconclusive"]
    actor: str = Field(min_length=1, max_length=100)
    notes: str = Field(min_length=1, max_length=8000)
    evidence_ids: list[str] = []


class FindingStatusIn(BaseModel):
    status: Literal["accepted_risk", "needs_verification"]
    actor: str = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=1, max_length=4000)


class EndpointIn(BaseModel):
    label: str = Field(min_length=1, max_length=100)
    project_id: str | None = None
    os: str | None = None
    consent: bool = Field(description="Owner consented to diagnostics on this device")


class EndpointOut(ORM):
    id: str
    project_id: str | None
    label: str
    os: str | None
    consent_recorded_at: datetime | None
    created_at: datetime


class IceCandidateOut(ORM):
    id: str
    stats_id: str | None
    side: str
    candidate_type: str
    protocol: str | None
    address: str | None
    address_class: str
    port: int | None
    relay_protocol: str | None
    network_type: str | None
    visible_to: list[str]


class CandidatePairOut(ORM):
    id: str
    stats_id: str
    local_candidate_stats_id: str | None
    remote_candidate_stats_id: str | None
    state: str | None
    nominated: bool | None
    selected: bool
    current_rtt: float | None
    bytes_sent: int | None
    bytes_received: int | None


class WebRTCSessionOut(ORM):
    id: str
    assessment_id: str | None
    endpoint_id: str | None
    source: str
    label: str | None
    selected_pair_id: str | None
    summary: dict[str, Any]
    evidence_id: str | None
    created_at: datetime


class WebRTCSessionDetail(WebRTCSessionOut):
    candidates: list[IceCandidateOut] = []
    pairs: list[CandidatePairOut] = []


class EventOut(BaseModel):
    id: str
    ts: datetime
    assessment_id: str | None
    endpoint_id: str | None
    channel: str
    kind: str
    severity: str
    summary: str
    data: dict[str, Any]
    evidence_ids: list[str]


class ModuleInfo(BaseModel):
    name: str
    title: str
    description: str
    intrusiveness: str
    target_kinds: list[str]
