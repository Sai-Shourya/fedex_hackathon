"""Tests for Incident Detection Agent."""

from __future__ import annotations

from backend.agents.detection_agent import detection_agent
from backend.schemas.incident_schema import IncidentBundle


def test_detect_confirmed_schema_incident() -> None:
    bundle = IncidentBundle.model_validate(
        {
            "incident_id": "DET-001",
            "timestamp": "2026-12-20T10:15:00Z",
            "alert": {
                "type": "data_freshness",
                "severity": "high",
                "component": "shipment_analytics",
                "message": "Shipment analytics table has not updated for 45 minutes",
            },
            "platform": {"name": "shipment_data_platform", "environment": "production"},
            "components": [
                {"name": "shipment_ingestion", "type": "pipeline"},
                {"name": "shipment_warehouse", "type": "database"},
                {"name": "shipment_analytics", "type": "dashboard"},
            ],
            "dependencies": [
                {"source": "shipment_ingestion", "target": "shipment_warehouse"},
                {"source": "shipment_warehouse", "target": "shipment_analytics"},
            ],
            "logs": [
                {
                    "timestamp": "2026-12-20T10:11:00Z",
                    "component": "shipment_ingestion",
                    "level": "ERROR",
                    "message": "Schema validation failed: required field shipment_status missing",
                }
            ],
            "pipeline_runs": [
                {"pipeline": "shipment_ingestion", "timestamp": "2026-12-20T10:11:00Z", "status": "FAILED"}
            ],
        }
    )
    det, col, tools = detection_agent.detect(bundle)
    assert det.is_incident is True
    assert det.classification_status == "confirmed"
    assert det.failure_class == "schema_or_data_contract"
    assert det.first_affected_component == "shipment_ingestion"
    assert det.severity in {"high", "critical"}
    assert len(col.evidence) >= 2
    assert "log_reader" in tools


def test_detect_false_alarm_when_all_healthy() -> None:
    bundle = IncidentBundle.model_validate(
        {
            "incident_id": "DET-002",
            "alert": {
                "type": "data_freshness",
                "severity": "medium",
                "component": "daily_summary",
                "message": "Transient warning",
            },
            "platform": {"name": "ops_platform", "environment": "production"},
            "logs": [
                {"component": "daily_summary", "level": "INFO", "message": "System healthy, completed successfully"}
            ],
            "metrics": [
                {"name": "table_freshness_minutes", "component": "daily_summary", "value": 3, "expected_max": 15}
            ],
            "pipeline_runs": [{"pipeline": "daily_summary", "status": "SUCCESS"}],
        }
    )
    det, _, _ = detection_agent.detect(bundle)
    assert det.is_incident is False
    assert det.classification_status == "false_alarm"
    assert det.severity == "low"


def test_detect_insufficient_information_when_empty() -> None:
    bundle = IncidentBundle.model_validate(
        {
            "incident_id": "DET-003",
            "alert": {
                "type": "unknown",
                "severity": "high",
                "component": "node_x",
                "message": "Alert without logs or metrics",
            },
            "platform": {"name": "ops_platform", "environment": "staging"},
        }
    )
    det, _, _ = detection_agent.detect(bundle)
    assert det.is_incident is False
    assert det.classification_status == "insufficient_information"
    assert det.severity == "low"


def test_correlate_related_vs_unrelated_alerts() -> None:
    related_bundle = IncidentBundle.model_validate(
        {
            "incident_id": "DET-004",
            "alerts": [
                {"type": "pipeline_failure", "severity": "high", "component": "a", "message": "A failed", "timestamp": "2026-12-20T10:00:00Z"},
                {"type": "data_freshness", "severity": "medium", "component": "b", "message": "B stale", "timestamp": "2026-12-20T10:05:00Z"},
            ],
            "dependencies": [{"source": "a", "target": "b"}],
            "platform": {"name": "p", "environment": "production"},
        }
    )
    det_rel, _, _ = detection_agent.detect(related_bundle)
    assert len(det_rel.alert_groups) == 1
    assert det_rel.multiple_unrelated_alerts_detected is False

    unrelated_bundle = IncidentBundle.model_validate(
        {
            "incident_id": "DET-005",
            "alerts": [
                {"type": "api_failure", "severity": "high", "component": "alpha", "message": "Alpha 504", "timestamp": "2026-12-20T01:00:00Z"},
                {"type": "data_quality", "severity": "low", "component": "zeta", "message": "Zeta duplicates", "timestamp": "2026-12-20T12:00:00Z"},
            ],
            "platform": {"name": "p", "environment": "production"},
        }
    )
    det_unrel, _, _ = detection_agent.detect(unrelated_bundle)
    assert len(det_unrel.alert_groups) == 2
    assert det_unrel.multiple_unrelated_alerts_detected is True
