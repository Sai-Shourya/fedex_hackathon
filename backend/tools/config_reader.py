"""Read-only adapter for configuration entries and change history."""

from __future__ import annotations

from backend.schemas.incident_schema import IncidentBundle
from backend.tools.base_tool import RawEvidenceItem, ReadOnlyEvidenceTool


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
