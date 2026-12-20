"""Read-only adapter for application logs and error logs."""

from __future__ import annotations

from backend.schemas.incident_schema import IncidentBundle
from backend.tools.base_tool import RawEvidenceItem, ReadOnlyEvidenceTool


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
