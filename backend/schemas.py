"""Incident inputs, evidence and diagnosis outputs."""

from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class IncidentInput(BaseModel):
    """Keep fields from new data sources even when our code does not use them yet."""

    model_config = ConfigDict(extra="allow")


class AlertInfo(IncidentInput):
    """Individual abnormal signal or alert entry."""

    alert_id: Optional[str] = None
    type: str = Field(..., min_length=1, description="Alert category, e.g. data_freshness")
    severity: str = Field(default="medium", description="Reported alert severity")
    component: str = Field(..., min_length=1, description="Alerted component name")
    message: str = Field(..., min_length=1, description="Human-readable alert description")
    timestamp: Optional[str] = None
    sla_breached: Optional[bool] = False
    business_impact: Optional[str] = None

    @field_validator("severity")
    @classmethod
    def normalize_severity(cls, value: str) -> str:
        normalized = value.strip().lower()
        allowed = {"critical", "high", "medium", "low", "info", "warning"}
        if normalized not in allowed:
            raise ValueError(f"Invalid alert severity '{value}'. Allowed: {sorted(allowed)}")
        return "medium" if normalized == "warning" else normalized


class PlatformInfo(IncidentInput):
    """Platform and environment metadata."""

    name: str = Field(default="unknown", min_length=1)
    environment: str = "unknown"
    owner: Optional[str] = None
    region: Optional[str] = None
    cloud_provider: Optional[str] = None


class ComponentInfo(IncidentInput):
    """Component node inside the data platform."""

    name: str = Field(..., min_length=1)
    type: str = Field(default="service")
    tier: Optional[str] = None
    owner: Optional[str] = None
    description: Optional[str] = None


class DependencyEdge(IncidentInput):
    """Directed dependency edge: source feeds or supports target."""

    source: str = Field(..., min_length=1)
    target: str = Field(..., min_length=1)
    relationship: Optional[str] = "feeds"


class LogEntry(IncidentInput):
    """Application or error log entry."""

    timestamp: Optional[str] = None
    component: str = Field(default="unknown")
    level: str = Field(default="INFO")
    message: str = Field(..., min_length=1)
    log_type: Optional[str] = None  # application | error | audit
    stack_trace: Optional[str] = None


class MetricEntry(IncidentInput):
    """Metric observation with optional expected thresholds."""

    name: str = Field(..., min_length=1)
    component: str = Field(default="unknown")
    value: float
    expected_max: Optional[float] = None
    expected_min: Optional[float] = None
    unit: Optional[str] = None
    timestamp: Optional[str] = None
    status: Optional[str] = None


class PipelineRunEntry(IncidentInput):
    """Pipeline execution history entry."""

    pipeline: str = Field(..., min_length=1)
    run_id: Optional[str] = None
    timestamp: Optional[str] = None
    status: str = Field(..., min_length=1)
    duration_seconds: Optional[float] = None
    error_message: Optional[str] = None
    exit_code: Optional[int] = None


class ChangeHistoryEntry(IncidentInput):
    """Change management, schema update, or deployment record."""

    timestamp: Optional[str] = None
    component: str = Field(default="unknown")
    change: str = Field(..., min_length=1)
    change_type: Optional[str] = None
    author: Optional[str] = None
    details: Optional[dict[str, Any]] = None


class GitCommitEntry(IncidentInput):
    """Read-only Git commit metadata entry."""

    commit_id: str = Field(..., min_length=1)
    timestamp: Optional[str] = None
    component: str = Field(default="unknown")
    author: Optional[str] = None
    message: str = Field(..., min_length=1)
    files_changed: list[str] = Field(default_factory=list)
    diff_summary: Optional[str] = None


class ConfigEntry(IncidentInput):
    """Configuration snapshot or setting entry."""

    component: str = Field(default="unknown")
    key: str = Field(..., min_length=1)
    value: Any = None
    previous_value: Any = None
    timestamp: Optional[str] = None
    source: Optional[str] = None


class SourceDataInfo(IncidentInput):
    """Source-data quality, profiling, or schema metadata."""

    source_name: str = Field(..., min_length=1)
    component: Optional[str] = None
    timestamp: Optional[str] = None
    record_count: Optional[int] = None
    null_ratio: Optional[float] = None
    duplicate_count: Optional[int] = None
    schema_version: Optional[str] = None
    anomalies: list[str] = Field(default_factory=list)
    summary: Optional[str] = None


class MetadataEntry(IncidentInput):
    """Pipeline or asset metadata record."""

    component: str = Field(default="unknown")
    key: str = Field(..., min_length=1)
    value: Any = None
    timestamp: Optional[str] = None


class PastIncidentRef(IncidentInput):
    """Historical incident record provided in the bundle."""

    incident_id: str = Field(..., min_length=1)
    component: str = Field(default="unknown")
    failure_class: Optional[str] = None
    root_cause: Optional[str] = None
    similarity_hint: Optional[str] = None
    timestamp: Optional[str] = None


class IncidentBundle(IncidentInput):
    """Primary Round 1 input contract for abnormal signals and evidence bundles.

    Supports both a single `alert` and multi-alert `alerts` payloads.
    All evidence arrays are optional so missing evidence never crashes the workflow.
    """

    incident_id: str = Field(..., min_length=1, max_length=128)
    timestamp: Optional[str] = None
    alert: Optional[AlertInfo] = None
    alerts: list[AlertInfo] = Field(default_factory=list)
    platform: PlatformInfo = Field(default_factory=PlatformInfo)
    components: list[ComponentInfo] = Field(default_factory=list)
    dependencies: list[DependencyEdge] = Field(default_factory=list)

    # Optional multi-source evidence sections
    logs: list[LogEntry] = Field(default_factory=list)
    error_logs: list[LogEntry] = Field(default_factory=list)
    metrics: list[MetricEntry] = Field(default_factory=list)
    pipeline_runs: list[PipelineRunEntry] = Field(default_factory=list)
    change_history: list[ChangeHistoryEntry] = Field(default_factory=list)
    git_commits: list[GitCommitEntry] = Field(default_factory=list)
    configurations: list[ConfigEntry] = Field(default_factory=list)
    source_data: list[SourceDataInfo] = Field(default_factory=list)
    metadata: list[MetadataEntry] = Field(default_factory=list)
    past_incidents: list[PastIncidentRef] = Field(default_factory=list)

    # Optional SLA / context hints
    sla_breached: bool = False
    business_impact_hint: Optional[str] = None
    use_external_adapters: bool = False

    @model_validator(mode="after")
    def ensure_at_least_one_alert(self) -> "IncidentBundle":
        if self.alert is None and not self.alerts:
            raise ValueError("Incident bundle must include either 'alert' or a non-empty 'alerts' list.")
        return self

    def all_alerts(self) -> list[AlertInfo]:
        """Return unified list of alerts preserving primary alert first."""
        if self.alert is None:
            return self.alerts.copy()
        return [self.alert, *self.alerts]

    def primary_alert(self) -> AlertInfo:
        """Return the primary alert for detection anchoring."""
        return self.alert or self.alerts[0]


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
    tool_calls: int = 0
    model_calls: int = 0
    cpu_seconds: float = 0.0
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
