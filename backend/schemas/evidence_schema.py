"""Pydantic v2 schemas for evidence, hypotheses, timeline, dependencies, and traces."""

from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, Field


DataOrigin = Literal["incident_bundle", "local_adapter_fixture", "database_history"]
HypothesisStatus = Literal["supported", "rejected", "inconclusive", "unverified"]


class EvidenceRecord(BaseModel):
    """Normalized, masked, read-only evidence record."""

    evidence_id: str
    source: str
    component: str
    timestamp: Optional[str] = None
    description: str
    content: str = ""
    relevance: float = Field(default=0.5, ge=0.0, le=1.0)
    data_origin: DataOrigin = "incident_bundle"
    tool_name: str = "bundle_reader"
    masked_fields: list[str] = Field(default_factory=list)
    flags: list[str] = Field(default_factory=list)  # e.g. prompt_injection, duplicate_of, missing_timestamp
    metadata: dict[str, Any] = Field(default_factory=dict)


class HypothesisRecord(BaseModel):
    """Candidate root-cause hypothesis and its evaluation outcome."""

    hypothesis_id: str
    description: str
    status: HypothesisStatus
    evidence_ids: list[str] = Field(default_factory=list)
    contradicting_evidence_ids: list[str] = Field(default_factory=list)
    score: float = Field(default=0.0, ge=0.0, le=1.0)
    reasoning: str = ""
    source_playbook: str = "unknown_fallback"


class TimelineEvent(BaseModel):
    """Chronological event strictly derived from timestamped evidence."""

    timestamp: str
    event: str
    component: str = "unknown"
    source: str = "unknown"
    evidence_ids: list[str] = Field(default_factory=list)


class ContradictionRecord(BaseModel):
    """Detected contradiction across evidence sources."""

    contradiction_id: str
    component: str
    description: str
    evidence_ids: list[str] = Field(default_factory=list)
    severity: Literal["high", "medium", "low"] = "medium"


class DependencyAnalysis(BaseModel):
    """Result of safe cycle-aware dependency tracing."""

    upstream_dependencies: dict[str, list[str]] = Field(default_factory=dict)
    downstream_dependencies: dict[str, list[str]] = Field(default_factory=dict)
    affected_components: list[str] = Field(default_factory=list)
    first_affected_component: Optional[str] = None
    propagation_order: list[str] = Field(default_factory=list)
    cycles_detected: list[list[str]] = Field(default_factory=list)
    has_cycle: bool = False
    isolated_components: list[str] = Field(default_factory=list)


class AlertGroup(BaseModel):
    """Group of correlated alerts (or standalone alert cluster)."""

    group_id: str
    primary_component: str
    alert_count: int
    alert_types: list[str] = Field(default_factory=list)
    alert_messages: list[str] = Field(default_factory=list)
    correlation_reason: str
    is_primary_incident_group: bool = True


class InvestigationTraceStep(BaseModel):
    """Audit log entry for an investigation step, tool call, or loop decision."""

    iteration: int
    stage: str
    action: str
    tool_name: Optional[str] = None
    reason: str
    new_evidence_count: int = 0
    evidence_ids: list[str] = Field(default_factory=list)
    hypothesis_changed: bool = False
    timestamp: str
