"""Tests for Root Cause Diagnosis Agent, causal chains, evidence grounding, and confidence."""

from __future__ import annotations

from backend.agents.orchestrator import incident_orchestrator
from backend.analysis.evidence_validation import evidence_validator
from backend.schemas.diagnosis_schema import DiagnosisOutput
from backend.schemas.incident_schema import IncidentBundle


def test_diagnosis_distinguishes_symptom_and_root_cause() -> None:
    bundle = IncidentBundle.model_validate(
        {
            "incident_id": "DIAG-001",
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
                {"name": "shipment_analytics", "type": "dashboard"},
            ],
            "dependencies": [{"source": "shipment_ingestion", "target": "shipment_analytics"}],
            "logs": [
                {
                    "timestamp": "2026-12-20T10:11:00Z",
                    "component": "shipment_ingestion",
                    "level": "ERROR",
                    "message": "Schema validation failed: required field shipment_status missing",
                }
            ],
            "metrics": [
                {"name": "table_freshness_minutes", "component": "shipment_analytics", "value": 45, "expected_max": 15, "timestamp": "2026-12-20T10:15:00Z"}
            ],
            "pipeline_runs": [
                {"pipeline": "shipment_ingestion", "timestamp": "2026-12-20T10:11:00Z", "status": "FAILED"}
            ],
            "change_history": [
                {"timestamp": "2026-12-20T10:05:00Z", "component": "shipment_source", "change": "Source schema updated"}
            ],
        }
    )
    output = incident_orchestrator.run(bundle)
    # Valid Pydantic round-trip
    parsed = DiagnosisOutput.model_validate(output.model_dump(mode="json"))

    assert parsed.diagnosis.symptom != parsed.diagnosis.root_cause
    assert "stale" in parsed.diagnosis.symptom.lower() or "45 minutes" in parsed.diagnosis.symptom.lower()
    assert "schema" in parsed.diagnosis.root_cause.lower()
    assert len(parsed.diagnosis.causal_chain) >= 3
    assert parsed.diagnosis.evidence_ids
    valid_ids = {ev.evidence_id for ev in parsed.investigation.evidence}
    assert set(parsed.diagnosis.evidence_ids).issubset(valid_ids)
    assert parsed.diagnosis.validation_passed is True
    assert parsed.execution_metadata.read_only_enforced is True
    assert "Incident Diagnosis Report" in parsed.human_readable_report


def test_evidence_validator_catches_fabricated_ids() -> None:
    bundle = IncidentBundle.model_validate(
        {
            "incident_id": "DIAG-002",
            "alert": {"type": "pipeline_failure", "severity": "high", "component": "etl", "message": "ETL failed"},
            "platform": {"name": "p", "environment": "production"},
            "logs": [{"component": "etl", "level": "ERROR", "message": "Pipeline failed"}],
        }
    )
    output = incident_orchestrator.run(bundle)
    output.diagnosis.evidence_ids.append("EV-999-FAKE")
    report = evidence_validator.validate(output.detection, output.investigation, output.diagnosis)
    assert report.passed is False
    assert "EV-999-FAKE" in report.invalid_evidence_ids
