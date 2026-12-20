"""Read-only adapter for pipeline execution history."""

from __future__ import annotations

from backend.schemas.incident_schema import IncidentBundle
from backend.tools.base_tool import RawEvidenceItem, ReadOnlyEvidenceTool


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
