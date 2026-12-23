"""Read-only evidence types and adapters."""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from backend.config import DATA_DIR
from backend.db.repository import incident_repository
from backend.schemas import IncidentBundle


@dataclass
class RawEvidenceItem:
    """A single piece of evidence, before masking and validation."""

    source: str
    component: str
    description: str
    content: str = ""
    timestamp: str | None = None
    relevance: float = 0.5
    data_origin: str = "incident_bundle"
    tool_name: str = "base_reader"
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        self.content = self.content or self.description
        self.relevance = max(0.0, min(1.0, self.relevance))
        self.metadata = self.metadata or {}


class ReadOnlyEvidenceTool(ABC):
    """Abstract base contract guaranteeing every tool performs read-only queries only.

    Subclasses MUST NOT write files, execute commands, commit code, modify configs,
    alter databases, restart services, or trigger deployments.
    """

    READ_ONLY: bool = True
    tool_name: str = "read_only_tool"
    supported_sources: tuple[str, ...] = ()

    @abstractmethod
    def fetch(self, bundle: IncidentBundle, include_local_fixtures: bool = False) -> list[RawEvidenceItem]:
        """Retrieve read-only evidence records for the supplied incident bundle."""

    @staticmethod
    def _read_local_json_dir(subdir: str, incident_id: str) -> list[dict[str, Any]]:
        """Read matching fixture JSON files from data/<subdir>/ if explicitly enabled."""
        folder: Path = DATA_DIR / subdir
        if not folder.exists():
            return []
        matches: list[dict[str, Any]] = []
        for path in sorted(folder.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(data, dict):
                if data.get("incident_id") == incident_id or subdir == "past_incidents":
                    matches.append(data)
            elif isinstance(data, list):
                for entry in data:
                    if isinstance(entry, dict) and (
                        entry.get("incident_id") == incident_id or subdir == "past_incidents"
                    ):
                        matches.append(entry)
        return matches


class ConfigReaderTool(ReadOnlyEvidenceTool):
    """Reads configuration snapshots and change-management records."""

    tool_name = "config_reader"
    supported_sources = ("configuration", "change_history")

    def fetch(self, bundle: IncidentBundle, include_local_fixtures: bool = False) -> list[RawEvidenceItem]:
        items: list[RawEvidenceItem] = []

        for cfg in bundle.configurations:
            delta = ""
            if cfg.previous_value is not None:
                delta = f" (changed from {cfg.previous_value} to {cfg.value})"
            else:
                delta = f" = {cfg.value}"
            desc = f"Config '{cfg.key}'{delta}"
            items.append(
                RawEvidenceItem(
                    source="configuration",
                    component=cfg.component or "unknown",
                    description=desc,
                    content=f"{desc} [source={cfg.source or 'bundle'}]",
                    timestamp=cfg.timestamp,
                    relevance=0.78 if cfg.previous_value is not None else 0.55,
                    data_origin="incident_bundle",
                    tool_name=self.tool_name,
                    metadata={"key": cfg.key, "changed": cfg.previous_value is not None},
                )
            )

        for chg in bundle.change_history:
            ctype = f" [{chg.change_type}]" if chg.change_type else ""
            author = f" by {chg.author}" if chg.author else ""
            desc = f"{chg.change}{ctype}{author}"
            content = desc
            if chg.details:
                content = f"{desc} | details={chg.details}"
            items.append(
                RawEvidenceItem(
                    source="change_history",
                    component=chg.component or "unknown",
                    description=desc,
                    content=content,
                    timestamp=chg.timestamp,
                    relevance=0.82,
                    data_origin="incident_bundle",
                    tool_name=self.tool_name,
                    metadata={"change_type": chg.change_type, "author": chg.author},
                )
            )

        return items


class GitReaderTool(ReadOnlyEvidenceTool):
    """Reads Git commit history supplied in the incident bundle."""

    tool_name = "git_reader"
    supported_sources = ("git_commits",)

    def fetch(self, bundle: IncidentBundle, include_local_fixtures: bool = False) -> list[RawEvidenceItem]:
        items: list[RawEvidenceItem] = []

        for commit in bundle.git_commits:
            files_part = f" | files={', '.join(commit.files_changed[:8])}" if commit.files_changed else ""
            author_part = f" by {commit.author}" if commit.author else ""
            desc = f"Commit {commit.commit_id[:10]}{author_part}: {commit.message}"
            content = f"{desc}{files_part}"
            if commit.diff_summary:
                content = f"{content}\nDiff summary: {commit.diff_summary}"

            items.append(
                RawEvidenceItem(
                    source="git_commits",
                    component=commit.component or "unknown",
                    description=desc,
                    content=content,
                    timestamp=commit.timestamp,
                    relevance=0.78,
                    data_origin="incident_bundle",
                    tool_name=self.tool_name,
                    metadata={"commit_id": commit.commit_id, "files_changed": commit.files_changed},
                )
            )

        return items


class IncidentHistoryReaderTool(ReadOnlyEvidenceTool):
    """Reads past incident records to identify recurring patterns without assuming causality."""

    tool_name = "incident_history_reader"
    supported_sources = ("past_incidents",)

    def fetch(self, bundle: IncidentBundle, include_local_fixtures: bool = False) -> list[RawEvidenceItem]:
        items: list[RawEvidenceItem] = []

        for ref in bundle.past_incidents:
            desc = f"Past incident {ref.incident_id} ({ref.failure_class or 'unknown'}): {ref.root_cause or ref.similarity_hint or 'no root cause recorded'}"
            items.append(
                RawEvidenceItem(
                    source="past_incidents",
                    component=ref.component or "unknown",
                    description=desc,
                    content=desc,
                    timestamp=ref.timestamp,
                    relevance=0.62,
                    data_origin="incident_bundle",
                    tool_name=self.tool_name,
                    metadata={"past_incident_id": ref.incident_id, "failure_class": ref.failure_class},
                )
            )

        # Match relevant database history strictly by component overlap
        component_names = {c.name for c in bundle.components} | {a.component for a in bundle.all_alerts()}
        for past in incident_repository.list_past_incidents_summary(exclude_incident_id=bundle.incident_id):
            if past.get("component") in component_names:
                desc = (
                    f"Historical DB incident {past['incident_id']} on {past['component']} "
                    f"[{past.get('failure_class')}]: {past.get('root_cause')}"
                )
                items.append(
                    RawEvidenceItem(
                        source="past_incidents",
                        component=str(past.get("component") or "unknown"),
                        description=desc,
                        content=desc,
                        timestamp=past.get("timestamp"),
                        relevance=0.58,
                        data_origin="database_history",
                        tool_name=self.tool_name,
                        metadata={"past_incident_id": past["incident_id"], "failure_class": past.get("failure_class")},
                    )
                )

        if include_local_fixtures and bundle.use_external_adapters:
            for record in self._read_local_json_dir("past_incidents", bundle.incident_id):
                if record.get("component") in component_names:
                    desc = f"Fixture history {record.get('incident_id')}: {record.get('root_cause', '')}"
                    items.append(
                        RawEvidenceItem(
                            source="past_incidents",
                            component=str(record.get("component", "unknown")),
                            description=desc,
                            content=desc,
                            timestamp=record.get("timestamp"),
                            relevance=0.52,
                            data_origin="local_adapter_fixture",
                            tool_name=self.tool_name,
                            metadata={"fixture": True},
                        )
                    )

        return items


class LogReaderTool(ReadOnlyEvidenceTool):
    """Reads application logs and error logs from the incident bundle and optional fixtures."""

    tool_name = "log_reader"
    supported_sources = ("application_logs", "error_logs")

    def fetch(self, bundle: IncidentBundle, include_local_fixtures: bool = False) -> list[RawEvidenceItem]:
        items: list[RawEvidenceItem] = []

        for entry in bundle.logs:
            level = (entry.level or "INFO").upper()
            is_error = level in {"ERROR", "FATAL", "CRITICAL"} or entry.log_type == "error"
            source = "error_logs" if is_error else "application_logs"
            relevance = 0.9 if is_error else (0.7 if level == "WARN" or level == "WARNING" else 0.5)
            content = entry.message
            if entry.stack_trace:
                content = f"{entry.message}\nStack trace:\n{entry.stack_trace}"
            items.append(
                RawEvidenceItem(
                    source=source,
                    component=entry.component or "unknown",
                    description=f"[{level}] {entry.message}",
                    content=content,
                    timestamp=entry.timestamp,
                    relevance=relevance,
                    data_origin="incident_bundle",
                    tool_name=self.tool_name,
                    metadata={"level": level, "has_stack_trace": bool(entry.stack_trace)},
                )
            )

        for entry in bundle.error_logs:
            level = (entry.level or "ERROR").upper()
            content = entry.message
            if entry.stack_trace:
                content = f"{entry.message}\nStack trace:\n{entry.stack_trace}"
            items.append(
                RawEvidenceItem(
                    source="error_logs",
                    component=entry.component or "unknown",
                    description=f"[{level}] {entry.message}",
                    content=content,
                    timestamp=entry.timestamp,
                    relevance=0.92,
                    data_origin="incident_bundle",
                    tool_name=self.tool_name,
                    metadata={"level": level, "has_stack_trace": bool(entry.stack_trace)},
                )
            )

        if include_local_fixtures and bundle.use_external_adapters:
            for record in self._read_local_json_dir("logs", bundle.incident_id):
                level = str(record.get("level", "INFO")).upper()
                msg = str(record.get("message", ""))
                if not msg:
                    continue
                items.append(
                    RawEvidenceItem(
                        source="error_logs" if level in {"ERROR", "FATAL", "CRITICAL"} else "application_logs",
                        component=str(record.get("component", "unknown")),
                        description=f"[{level}] {msg}",
                        content=msg,
                        timestamp=record.get("timestamp"),
                        relevance=0.8 if level in {"ERROR", "FATAL", "CRITICAL"} else 0.5,
                        data_origin="local_adapter_fixture",
                        tool_name=self.tool_name,
                        metadata={"level": level, "fixture": True},
                    )
                )

        return items


class MetadataReaderTool(ReadOnlyEvidenceTool):
    """Reads pipeline metadata, source-data profiling stats, and dependency topology."""

    tool_name = "metadata_reader"
    supported_sources = ("pipeline_metadata", "source_data", "dependencies")

    def fetch(self, bundle: IncidentBundle, include_local_fixtures: bool = False) -> list[RawEvidenceItem]:
        items: list[RawEvidenceItem] = []

        for meta in bundle.metadata:
            desc = f"Metadata '{meta.key}' = {meta.value}"
            items.append(
                RawEvidenceItem(
                    source="pipeline_metadata",
                    component=meta.component or "unknown",
                    description=desc,
                    content=desc,
                    timestamp=meta.timestamp,
                    relevance=0.6,
                    data_origin="incident_bundle",
                    tool_name=self.tool_name,
                    metadata={"key": meta.key},
                )
            )

        for src in bundle.source_data:
            parts = [f"Source '{src.source_name}'"]
            if src.schema_version:
                parts.append(f"schema_version={src.schema_version}")
            if src.record_count is not None:
                parts.append(f"records={src.record_count}")
            if src.null_ratio is not None:
                parts.append(f"null_ratio={src.null_ratio:.2%}")
            if src.duplicate_count is not None:
                parts.append(f"duplicates={src.duplicate_count}")
            if src.anomalies:
                parts.append(f"anomalies={', '.join(src.anomalies)}")
            if src.summary:
                parts.append(src.summary)
            desc = " | ".join(parts)
            has_issue = bool(src.anomalies) or (src.duplicate_count or 0) > 0 or (src.null_ratio or 0) > 0.1
            items.append(
                RawEvidenceItem(
                    source="source_data",
                    component=src.component or src.source_name,
                    description=desc,
                    content=desc,
                    timestamp=src.timestamp,
                    relevance=0.88 if has_issue else 0.55,
                    data_origin="incident_bundle",
                    tool_name=self.tool_name,
                    metadata={
                        "source_name": src.source_name,
                        "has_anomaly": has_issue,
                        "duplicate_count": src.duplicate_count,
                        "null_ratio": src.null_ratio,
                    },
                )
            )

        if bundle.dependencies:
            edges_str = ", ".join(f"{e.source} -> {e.target}" for e in bundle.dependencies[:25])
            desc = f"Dependency topology ({len(bundle.dependencies)} edges): {edges_str}"
            items.append(
                RawEvidenceItem(
                    source="dependencies",
                    component=bundle.primary_alert().component,
                    description=desc,
                    content=desc,
                    timestamp=None,
                    relevance=0.65,
                    data_origin="incident_bundle",
                    tool_name=self.tool_name,
                    metadata={"edge_count": len(bundle.dependencies)},
                )
            )

        if include_local_fixtures and bundle.use_external_adapters:
            for record in self._read_local_json_dir("metadata", bundle.incident_id):
                key = str(record.get("key", "metadata"))
                val = record.get("value", "")
                items.append(
                    RawEvidenceItem(
                        source="pipeline_metadata",
                        component=str(record.get("component", "unknown")),
                        description=f"Metadata '{key}' = {val}",
                        content=f"Metadata '{key}' = {val}",
                        timestamp=record.get("timestamp"),
                        relevance=0.55,
                        data_origin="local_adapter_fixture",
                        tool_name=self.tool_name,
                        metadata={"fixture": True},
                    )
                )

        return items


class MetricsReaderTool(ReadOnlyEvidenceTool):
    """Reads metrics from incident bundles and optional local demo fixtures."""

    tool_name = "metrics_reader"
    supported_sources = ("metrics",)

    def fetch(self, bundle: IncidentBundle, include_local_fixtures: bool = False) -> list[RawEvidenceItem]:
        items: list[RawEvidenceItem] = []

        for metric in bundle.metrics:
            breached = False
            breach_detail = "within expected threshold"
            breach_ratio = 1.0

            if metric.expected_max is not None and metric.value > metric.expected_max:
                breached = True
                breach_ratio = (
                    metric.value / metric.expected_max if metric.expected_max > 0 else float("inf")
                )
                breach_detail = f"exceeds expected_max={metric.expected_max}"
            elif metric.expected_min is not None and metric.value < metric.expected_min:
                breached = True
                breach_ratio = (
                    metric.expected_min / metric.value if metric.value > 0 else float("inf")
                )
                breach_detail = f"below expected_min={metric.expected_min}"

            unit = f" {metric.unit}" if metric.unit else ""
            desc = f"Metric {metric.name}={metric.value}{unit} ({breach_detail})"
            items.append(
                RawEvidenceItem(
                    source="metrics",
                    component=metric.component or "unknown",
                    description=desc,
                    content=desc,
                    timestamp=metric.timestamp,
                    relevance=0.88 if breached else 0.45,
                    data_origin="incident_bundle",
                    tool_name=self.tool_name,
                    metadata={
                        "metric_name": metric.name,
                        "value": metric.value,
                        "expected_max": metric.expected_max,
                        "expected_min": metric.expected_min,
                        "breached": breached,
                        "breach_ratio": round(breach_ratio, 2) if breach_ratio != float("inf") else None,
                    },
                )
            )

        if include_local_fixtures and bundle.use_external_adapters:
            for record in self._read_local_json_dir("metrics", bundle.incident_id):
                name = str(record.get("name", ""))
                if not name:
                    continue
                val = record.get("value")
                emax = record.get("expected_max")
                breached = emax is not None and isinstance(val, (int, float)) and val > emax
                desc = f"Metric {name}={val}" + (f" (expected_max={emax})" if emax is not None else "")
                items.append(
                    RawEvidenceItem(
                        source="metrics",
                        component=str(record.get("component", "unknown")),
                        description=desc,
                        content=desc,
                        timestamp=record.get("timestamp"),
                        relevance=0.8 if breached else 0.4,
                        data_origin="local_adapter_fixture",
                        tool_name=self.tool_name,
                        metadata={"metric_name": name, "value": val, "expected_max": emax, "breached": breached},
                    )
                )

        return items


class PipelineReaderTool(ReadOnlyEvidenceTool):
    """Reads pipeline execution run statuses, errors, and exit codes."""

    tool_name = "pipeline_reader"
    supported_sources = ("pipeline_execution_history",)

    def fetch(self, bundle: IncidentBundle, include_local_fixtures: bool = False) -> list[RawEvidenceItem]:
        items: list[RawEvidenceItem] = []

        for run in bundle.pipeline_runs:
            status_upper = (run.status or "UNKNOWN").upper()
            failed = status_upper in {"FAILED", "ERROR", "CRASHED", "TIMEOUT", "KILLED", "ABORTED"}
            parts = [f"Pipeline run '{run.pipeline}' status={status_upper}"]
            if run.run_id:
                parts.append(f"run_id={run.run_id}")
            if run.exit_code is not None:
                parts.append(f"exit_code={run.exit_code}")
            if run.duration_seconds is not None:
                parts.append(f"duration={run.duration_seconds}s")
            if run.error_message:
                parts.append(f"error={run.error_message}")
            summary = " | ".join(parts)

            items.append(
                RawEvidenceItem(
                    source="pipeline_execution_history",
                    component=run.pipeline,
                    description=summary,
                    content=summary,
                    timestamp=run.timestamp,
                    relevance=0.92 if failed else 0.55,
                    data_origin="incident_bundle",
                    tool_name=self.tool_name,
                    metadata={
                        "status": status_upper,
                        "failed": failed,
                        "exit_code": run.exit_code,
                        "run_id": run.run_id,
                    },
                )
            )

        return items
