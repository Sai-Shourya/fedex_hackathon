"""Tests for Investigation Agent, dependency cycle handling, timeline, deduplication, and fallback."""

from __future__ import annotations

from backend.agents.detection_agent import detection_agent
from backend.agents.investigation_agent import investigation_agent
from backend.investigation.dependency_tracer import dependency_tracer
from backend.investigation.playbook_manager import Playbook, playbook_manager
from backend.schemas.incident_schema import IncidentBundle


def test_cyclic_dependency_safe_traversal() -> None:
    bundle = IncidentBundle.model_validate(
        {
            "incident_id": "INV-CYC",
            "alert": {"type": "pipeline_failure", "severity": "high", "component": "c", "message": "Stalled"},
            "platform": {"name": "p", "environment": "production"},
            "components": [{"name": "a"}, {"name": "b"}, {"name": "c"}],
            "dependencies": [
                {"source": "a", "target": "b"},
                {"source": "b", "target": "c"},
                {"source": "c", "target": "a"},
            ],
            "logs": [{"timestamp": "2026-12-20T10:00:00Z", "component": "a", "level": "ERROR", "message": "Job failed"}],
        }
    )
    det, col, _ = detection_agent.detect(bundle)
    dep = dependency_tracer.analyze(bundle, col.evidence, anchor_component="c")
    assert dep.has_cycle is True
    assert len(dep.cycles_detected) >= 1
    assert set(dep.affected_components) == {"a", "b", "c"}
    assert det.first_affected_component == "a"


def test_duplicate_evidence_and_missing_timestamps() -> None:
    bundle = IncidentBundle.model_validate(
        {
            "incident_id": "INV-DUP",
            "alert": {"type": "sql_error", "severity": "high", "component": "dbt_job", "message": "SQL error"},
            "platform": {"name": "p", "environment": "production"},
            "logs": [
                {"timestamp": "2026-12-20T10:00:00Z", "component": "dbt_job", "level": "ERROR", "message": "Unknown column foo"},
                {"timestamp": "2026-12-20T10:00:00Z", "component": "dbt_job", "level": "ERROR", "message": "Unknown column foo"},
                {"component": "dbt_job", "level": "WARN", "message": "Untimestamped warning"},
            ],
        }
    )
    det, col, _ = detection_agent.detect(bundle)
    assert col.duplicate_skipped >= 1
    inv, _ = investigation_agent.investigate(bundle, det)
    assert len(inv.untimestamped_evidence_ids) >= 1
    for evt in inv.timeline:
        assert evt.timestamp != ""


def test_unknown_failure_class_uses_fallback_playbook() -> None:
    bundle = IncidentBundle.model_validate(
        {
            "incident_id": "INV-UNK",
            "alert": {"type": "weird_signal", "severity": "medium", "component": "edge_box", "message": "Harmonic drift X42"},
            "platform": {"name": "p", "environment": "production"},
            "logs": [{"timestamp": "2026-12-20T10:00:00Z", "component": "edge_box", "level": "ERROR", "message": "Parity anomaly Z-99"}],
        }
    )
    det, _, _ = detection_agent.detect(bundle)
    assert det.failure_class == "unknown_fallback"
    inv, _ = investigation_agent.investigate(bundle, det)
    assert inv.playbook_used == "unknown_fallback"
    assert len(inv.hypotheses) >= 1


def test_dynamic_playbook_registration_extensibility() -> None:
    custom = Playbook(
        id="custom_iot_sensor_drift",
        display_name="IoT Sensor Drift",
        description="Test custom playbook registration",
        keywords=["sensor drift"],
        relevant_evidence_sources=["metrics", "error_logs"],
    )
    playbook_manager.register_playbook(custom)
    try:
        fetched = playbook_manager.get_playbook("custom_iot_sensor_drift")
        assert fetched.id == "custom_iot_sensor_drift"
        assert fetched.display_name == "IoT Sensor Drift"
    finally:
        # Clean up test playbook
        playbook_manager._playbooks.pop("custom_iot_sensor_drift", None)
