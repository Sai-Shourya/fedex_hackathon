"""Read-only adapter for operational metrics and threshold breaches."""

from __future__ import annotations

from backend.schemas.incident_schema import IncidentBundle
from backend.tools.base_tool import RawEvidenceItem, ReadOnlyEvidenceTool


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
