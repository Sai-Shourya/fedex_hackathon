"""Read-only adapter for historical incident records (bundle, fixture, and PostgreSQL history)."""

from __future__ import annotations

from backend.db.repository import incident_repository
from backend.schemas.incident_schema import IncidentBundle
from backend.tools.base_tool import RawEvidenceItem, ReadOnlyEvidenceTool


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
