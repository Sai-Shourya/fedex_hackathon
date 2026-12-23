"""Pydantic v2 schemas for incoming incident bundles."""

from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class AlertInfo(BaseModel):
    """Individual abnormal signal or alert entry."""

    model_config = ConfigDict(extra="allow")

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


class PlatformInfo(BaseModel):
    """Platform and environment metadata."""

    model_config = ConfigDict(extra="allow")

    name: str = Field(default="unknown", min_length=1)
    environment: str = "unknown"
    owner: Optional[str] = None
    region: Optional[str] = None
    cloud_provider: Optional[str] = None


class ComponentInfo(BaseModel):
    """Component node inside the data platform."""

    model_config = ConfigDict(extra="allow")

    name: str = Field(..., min_length=1)
    type: str = Field(default="service")
    tier: Optional[str] = None
    owner: Optional[str] = None
    description: Optional[str] = None


class DependencyEdge(BaseModel):
    """Directed dependency edge: source feeds or supports target."""

    model_config = ConfigDict(extra="allow")

    source: str = Field(..., min_length=1)
    target: str = Field(..., min_length=1)
    relationship: Optional[str] = "feeds"


class LogEntry(BaseModel):
    """Application or error log entry."""

    model_config = ConfigDict(extra="allow")

    timestamp: Optional[str] = None
    component: str = Field(default="unknown")
    level: str = Field(default="INFO")
    message: str = Field(..., min_length=1)
    log_type: Optional[str] = None  # application | error | audit
    stack_trace: Optional[str] = None


class MetricEntry(BaseModel):
    """Metric observation with optional expected thresholds."""

    model_config = ConfigDict(extra="allow")

    name: str = Field(..., min_length=1)
    component: str = Field(default="unknown")
    value: float
    expected_max: Optional[float] = None
    expected_min: Optional[float] = None
    unit: Optional[str] = None
    timestamp: Optional[str] = None
    status: Optional[str] = None


class PipelineRunEntry(BaseModel):
    """Pipeline execution history entry."""

    model_config = ConfigDict(extra="allow")

    pipeline: str = Field(..., min_length=1)
    run_id: Optional[str] = None
    timestamp: Optional[str] = None
    status: str = Field(..., min_length=1)
    duration_seconds: Optional[float] = None
    error_message: Optional[str] = None
    exit_code: Optional[int] = None


class ChangeHistoryEntry(BaseModel):
    """Change management, schema update, or deployment record."""

    model_config = ConfigDict(extra="allow")

    timestamp: Optional[str] = None
    component: str = Field(default="unknown")
    change: str = Field(..., min_length=1)
    change_type: Optional[str] = None
    author: Optional[str] = None
    details: Optional[dict[str, Any]] = None


class GitCommitEntry(BaseModel):
    """Read-only Git commit metadata entry."""

    model_config = ConfigDict(extra="allow")

    commit_id: str = Field(..., min_length=1)
    timestamp: Optional[str] = None
    component: str = Field(default="unknown")
    author: Optional[str] = None
    message: str = Field(..., min_length=1)
    files_changed: list[str] = Field(default_factory=list)
    diff_summary: Optional[str] = None


class ConfigEntry(BaseModel):
    """Configuration snapshot or setting entry."""

    model_config = ConfigDict(extra="allow")

    component: str = Field(default="unknown")
    key: str = Field(..., min_length=1)
    value: Any = None
    previous_value: Any = None
    timestamp: Optional[str] = None
    source: Optional[str] = None


class SourceDataInfo(BaseModel):
    """Source-data quality, profiling, or schema metadata."""

    model_config = ConfigDict(extra="allow")

    source_name: str = Field(..., min_length=1)
    component: Optional[str] = None
    timestamp: Optional[str] = None
    record_count: Optional[int] = None
    null_ratio: Optional[float] = None
    duplicate_count: Optional[int] = None
    schema_version: Optional[str] = None
    anomalies: list[str] = Field(default_factory=list)
    summary: Optional[str] = None


class MetadataEntry(BaseModel):
    """Pipeline or asset metadata record."""

    model_config = ConfigDict(extra="allow")

    component: str = Field(default="unknown")
    key: str = Field(..., min_length=1)
    value: Any = None
    timestamp: Optional[str] = None


class PastIncidentRef(BaseModel):
    """Historical incident record provided in the bundle."""

    model_config = ConfigDict(extra="allow")

    incident_id: str = Field(..., min_length=1)
    component: str = Field(default="unknown")
    failure_class: Optional[str] = None
    root_cause: Optional[str] = None
    similarity_hint: Optional[str] = None
    timestamp: Optional[str] = None


class IncidentBundle(BaseModel):
    """Primary Round 1 input contract for abnormal signals and evidence bundles.

    Supports both a single `alert` and multi-alert `alerts` payloads.
    All evidence arrays are optional so missing evidence never crashes the workflow.
    """

    model_config = ConfigDict(extra="allow")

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
        combined: list[AlertInfo] = []
        if self.alert is not None:
            combined.append(self.alert)
        combined.extend(self.alerts)
        # Ensure each alert carries a timestamp fallback only if originally present
        return combined

    def primary_alert(self) -> AlertInfo:
        """Return the primary alert for detection anchoring."""
        alerts = self.all_alerts()
        return alerts[0]
