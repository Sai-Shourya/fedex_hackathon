"""Read-only adapter for pipeline metadata, source-data profiles, and dependencies."""

from __future__ import annotations

from backend.schemas.incident_schema import IncidentBundle
from backend.tools.base_tool import RawEvidenceItem, ReadOnlyEvidenceTool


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
