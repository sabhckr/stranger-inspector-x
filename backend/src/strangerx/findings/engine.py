"""Persist observations and promote them to findings via rules."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from strangerx.analyzers.base import Obs
from strangerx.core.ids import new_id, utcnow
from strangerx.core.redact import redact_mapping
from strangerx.db.models import Finding, FindingEvidence, Observation
from strangerx.events.bus import EventBus
from strangerx.findings.rules import Rule, rule_for

OPEN_STATUSES = ("potential", "needs_verification", "confirmed", "accepted_risk")


@dataclass
class EngineResult:
    observations: list[Observation] = field(default_factory=list)
    new_findings: list[Finding] = field(default_factory=list)
    reobserved: list[Finding] = field(default_factory=list)
    skipped_no_evidence: int = 0


def dedup_key(project_id: str, rule_id: str, asset: str) -> str:
    return hashlib.sha256(f"{project_id}|{rule_id}|{asset.lower()}".encode()).hexdigest()


def _initial_status(rule: Rule) -> str:
    if rule.direct:
        return "confirmed"
    return "needs_verification" if rule.confidence == "high" else "potential"


def _reproduction(rule: Rule, obs: Obs) -> str:
    if rule.method == "browser_instrumentation":
        return (f"On the observing device ({obs.observed_by or 'unspecified endpoint'}), join a "
                f"session in the target app, export RTCPeerConnection.getStats() (or "
                f"chrome://webrtc-internals), and inspect the entries referenced in the evidence. "
                f"Analyzer: {obs.analyzer}; asset: {obs.asset}.")
    if rule.method == "endpoint_diagnostics":
        return (f"On the test device ({obs.observed_by or 'unspecified endpoint'}), run the agent "
                f"operation that produced the linked evidence (e.g. `six-agent run-op "
                f"net.interfaces`) and inspect the reported addresses. Asset: {obs.asset}.")
    if rule.method == "packet_capture":
        return (f"Capture traffic on the observing device ({obs.observed_by or 'controller'}) "
                f"while using the target app (SIX live capture or a Wireshark PCAPNG import) and "
                f"inspect the flows referenced in the linked capture evidence. Asset: {obs.asset}.")
    if rule.method == "controlled_validation":
        return (f"Send the same request recorded in the evidence to {obs.asset} with the probe "
                f"Origin shown in the observed data and compare Access-Control-* response headers.")
    return (f"Request {obs.asset} as an unauthenticated client (module '{obs.analyzer}') and "
            f"inspect the response metadata stored in the linked evidence.")


def _observed_text(obs: Obs) -> str:
    return obs.detail


def process(session: Session, bus: EventBus | None, *, project_id: str,
            assessment_id: str | None, observations: list[Obs],
            endpoint_id: str | None = None) -> EngineResult:
    result = EngineResult()
    for o in observations:
        row = Observation(id=new_id("obs"), assessment_id=assessment_id, analyzer=o.analyzer,
                          category=o.category, key=o.key, status=o.status, asset=o.asset[:2048],
                          detail=o.detail, data=redact_mapping(o.data),
                          observed_by=o.observed_by or endpoint_id, visibility=o.visibility,
                          evidence_ids=o.evidence_ids)
        session.add(row)
        result.observations.append(row)
        rule = rule_for(o.key, o.status)
        if rule is None:
            continue
        if not o.evidence_ids:
            result.skipped_no_evidence += 1
            continue
        key = dedup_key(project_id, rule.id, o.asset)
        existing = session.scalars(select(Finding).where(
            Finding.project_id == project_id, Finding.dedup_key == key)).first()
        if existing:
            linked = {fe.evidence_id for fe in session.scalars(
                select(FindingEvidence).where(FindingEvidence.finding_id == existing.id))}
            for ev in o.evidence_ids:
                if ev not in linked:
                    session.add(FindingEvidence(finding_id=existing.id, evidence_id=ev))
            existing.observation_ids = [*existing.observation_ids, row.id]
            existing.updated_at = utcnow()
            result.reobserved.append(existing)
            continue
        f = Finding(
            id=new_id("fnd"), project_id=project_id, assessment_id=assessment_id,
            rule_id=rule.id, dedup_key=key, title=rule.title, description=o.detail,
            category=o.category, severity=rule.severity, confidence=rule.confidence,
            status=_initial_status(rule), affected_asset=o.asset[:2048],
            discovery_method=rule.method, expected=rule.expected, observed=_observed_text(o),
            reproduction=_reproduction(rule, o), impact=rule.impact,
            remediation=rule.remediation, false_positive_notes=rule.false_positives,
            references=list(rule.references), observation_ids=[row.id],
            endpoint_id=o.observed_by or endpoint_id,
        )
        session.add(f)
        session.flush()
        for ev in dict.fromkeys(o.evidence_ids):
            session.add(FindingEvidence(finding_id=f.id, evidence_id=ev))
        result.new_findings.append(f)
    session.commit()
    if bus is not None:
        _publish(session, bus, assessment_id, endpoint_id, result)
    return result


def finding_event_data(f: Finding) -> dict[str, Any]:
    return {"finding_id": f.id, "rule_id": f.rule_id, "title": f.title, "severity": f.severity,
            "confidence": f.confidence, "status": f.status, "affected_asset": f.affected_asset,
            "category": f.category, "endpoint_id": f.endpoint_id}


def _publish(session: Session, bus: EventBus, assessment_id: str | None,
             endpoint_id: str | None, result: EngineResult) -> None:
    if result.observations:
        counts: dict[str, int] = {}
        for o in result.observations:
            counts[o.status] = counts.get(o.status, 0) + 1
        bus.publish(session, kind="analysis.observations", assessment_id=assessment_id,
                    endpoint_id=endpoint_id,
                    summary=f"{len(result.observations)} observations recorded",
                    data={"by_status": counts,
                          "analyzers": sorted({o.analyzer for o in result.observations})})
    for f in result.new_findings:
        bus.publish(session, kind="finding.created", channel="finding", severity=f.severity,
                    assessment_id=assessment_id, endpoint_id=f.endpoint_id,
                    summary=f"{f.title} — {f.affected_asset[:120]}",
                    data=finding_event_data(f),
                    evidence_ids=[e.id for e in f.evidence] if f.evidence else [])
    if result.reobserved:
        bus.publish(session, kind="finding.reobserved", assessment_id=assessment_id,
                    summary=f"{len(result.reobserved)} existing finding(s) observed again",
                    data={"finding_ids": [f.id for f in result.reobserved]})
