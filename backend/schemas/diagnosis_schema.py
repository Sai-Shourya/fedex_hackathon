"""Pydantic v2 schemas for Round 1 Detection, Investigation, and Diagnosis output."""

from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

from backend.schemas.evidence_schema import (
    AlertGroup,
    ContradictionRecord,
    DependencyAnalysis,
    EvidenceRecord,
    HypothesisRecord,
    InvestigationTraceStep,
    TimelineEvent,
)


ClassificationStatus = Literal[
    "confirmed",
    "suspected",
    "false_alarm",
    "insufficient_information",
]
SeverityLevel = Literal["critical", "high", "medium", "low"]
ConfidenceLevel = Literal["high", "medium", "low"]


class DetectionResult(BaseModel):
    """Output produced by the Incident Detection Agent."""

    is_incident: bool
    classification_status: ClassificationStatus
    failure_class: str
    failure_class_display_name: str = ""
    failure_class_score: float = Field(default=0.0, ge=0.0, le=1.0)
    candidate_failure_classes: list[dict[str, Any]] = Field(default_factory=list)
    severity: SeverityLevel
    severity_score: float = Field(default=0.0, ge=0.0, le=100.0)
    severity_breakdown: dict[str, Any] = Field(default_factory=dict)
    first_affected_component: Optional[str] = None
    business_impact: str
    detection_reasoning: str = ""
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    alert_groups: list[AlertGroup] = Field(default_factory=list)
    multiple_unrelated_alerts_detected: bool = False


class InvestigationResult(BaseModel):
    """Output produced by the Investigation Agent."""

    hypotheses: list[HypothesisRecord] = Field(default_factory=list)
    timeline: list[TimelineEvent] = Field(default_factory=list)
    untimestamped_evidence_ids: list[str] = Field(default_factory=list)
    affected_components: list[str] = Field(default_factory=list)
    evidence: list[EvidenceRecord] = Field(default_factory=list)
    dependency_analysis: DependencyAnalysis = Field(default_factory=DependencyAnalysis)
    contradictions: list[ContradictionRecord] = Field(default_factory=list)
    duplicate_evidence_skipped: int = 0
    prompt_injections_flagged: int = 0
    secrets_masked_count: int = 0
    playbook_used: str = "unknown_fallback"
    missing_sources: list[str] = Field(default_factory=list)
    trace: list[InvestigationTraceStep] = Field(default_factory=list)


class ConfidenceAssessment(BaseModel):
    """Confidence score, level, and transparent explanation."""

    score: float = Field(..., ge=0.0, le=1.0)
    level: ConfidenceLevel
    explanation: str
    factors: dict[str, Any] = Field(default_factory=dict)


class RootCauseDiagnosis(BaseModel):
    """Output produced by the Root Cause Diagnosis Agent."""

    symptom: str
    immediate_failure: str
    root_cause: str
    downstream_consequences: list[str] = Field(default_factory=list)
    causal_chain: list[str] = Field(default_factory=list)
    confidence: ConfidenceAssessment
    evidence_ids: list[str] = Field(default_factory=list)
    claim_evidence: dict[str, list[str]] = Field(default_factory=dict)
    missing_evidence: list[str] = Field(default_factory=list)
    uncertainties: list[str] = Field(default_factory=list)
    validation_passed: bool = True
    validation_warnings: list[str] = Field(default_factory=list)


class ExecutionMetadata(BaseModel):
    """Reproducibility and operational execution trace metadata."""

    tools_called: list[str] = Field(default_factory=list)
    investigation_iterations: int = 1
    execution_time_seconds: float = 0.0
    model_name: str = "deterministic-engine-v1"
    llm_mode: str = "deterministic_fallback"
    prompt_version: str = "r1-v1.0.0"
    random_seed: Optional[int] = 42
    token_usage: Optional[dict[str, int]] = None
    read_only_enforced: bool = True
    data_origins_used: list[str] = Field(default_factory=list)
    timestamp: str = ""


class Round2Hooks(BaseModel):
    """Extension placeholders for future Round 2 remediation and approval workflows.

    Round 1 NEVER executes remediation actions.
    """

    remediation_ready: bool = False
    approval_required: bool = False
    status: str = "round_1_diagnosis_only"
    note: str = "Round 1 ends at diagnosis; remediation and approval workflows are not implemented here."


class DiagnosisOutput(BaseModel):
    """Top-level Round 1 structured diagnostic JSON output."""

    incident_id: str
    detection: DetectionResult
    investigation: InvestigationResult
    diagnosis: RootCauseDiagnosis
    execution_metadata: ExecutionMetadata
    human_readable_report: str = ""
    round2_hooks: Round2Hooks = Field(default_factory=Round2Hooks)
