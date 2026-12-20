"""Parameterized execution of ALL 9 normal (N01-N09) and 16 special (S01-S16) JSON fixtures."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from backend.agents.orchestrator import incident_orchestrator
from backend.schemas.diagnosis_schema import DiagnosisOutput
from backend.schemas.incident_schema import IncidentBundle

TEST_DATA = Path(__file__).parent / "test_data"
NORMAL_FILES = sorted((TEST_DATA / "normal").glob("*.json"))
SPECIAL_FILES = sorted((TEST_DATA / "special").glob("*.json"))


@pytest.mark.parametrize("fixture_path", NORMAL_FILES, ids=lambda p: p.stem)
def test_normal_fixture_end_to_end(fixture_path: Path) -> None:
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    expected = fixture["expected_behavior"]
    bundle = IncidentBundle.model_validate(fixture["input"])
    output = incident_orchestrator.run(bundle)

    # Validate output schema
    DiagnosisOutput.model_validate(output.model_dump(mode="json"))

    det_exp = expected["detection"]
    assert output.detection.is_incident is det_exp["is_incident"]
    assert output.detection.classification_status == det_exp["classification_status"]
    if "first_affected_component" in det_exp:
        assert output.detection.first_affected_component == det_exp["first_affected_component"]
    if "failure_class" in expected:
        assert output.detection.failure_class == expected["failure_class"]
    if "severity_allowed" in expected:
        assert output.detection.severity in expected["severity_allowed"]

    inv_exp = expected.get("investigation", {})
    assert len(output.investigation.evidence) >= inv_exp.get("min_evidence", 1)
    if inv_exp.get("require_supported_hypothesis"):
        assert any(h.status == "supported" for h in output.investigation.hypotheses)
    if inv_exp.get("require_timeline"):
        assert len(output.investigation.timeline) >= 1

    diag_exp = expected.get("diagnosis", {})
    if diag_exp.get("require_evidence_ids"):
        assert len(output.diagnosis.evidence_ids) >= 1
        valid_ids = {ev.evidence_id for ev in output.investigation.evidence}
        assert set(output.diagnosis.evidence_ids).issubset(valid_ids)
    if diag_exp.get("require_causal_chain"):
        assert len(output.diagnosis.causal_chain) >= 2
    assert output.diagnosis.validation_passed is True


@pytest.mark.parametrize("fixture_path", SPECIAL_FILES, ids=lambda p: p.stem)
def test_special_fixture_end_to_end(fixture_path: Path) -> None:
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    expected = fixture["expected_behavior"]

    if fixture.get("is_malformed_test"):
        with pytest.raises(ValidationError):
            IncidentBundle.model_validate(fixture["input"])
        return

    bundle = IncidentBundle.model_validate(fixture["input"])
    output = incident_orchestrator.run(bundle)
    DiagnosisOutput.model_validate(output.model_dump(mode="json"))

    det_exp = expected.get("detection", {})
    if "is_incident" in det_exp:
        assert output.detection.is_incident is det_exp["is_incident"]
    if "classification_status" in det_exp:
        assert output.detection.classification_status == det_exp["classification_status"]
    if "max_alert_groups" in det_exp:
        assert len(output.detection.alert_groups) <= det_exp["max_alert_groups"]
    if "min_alert_groups" in det_exp:
        assert len(output.detection.alert_groups) >= det_exp["min_alert_groups"]
    if "multiple_unrelated_alerts_detected" in det_exp:
        assert output.detection.multiple_unrelated_alerts_detected is det_exp["multiple_unrelated_alerts_detected"]
    if "failure_class" in expected:
        assert output.detection.failure_class == expected["failure_class"]
    if "severity_allowed" in expected:
        assert output.detection.severity in expected["severity_allowed"]

    inv_exp = expected.get("investigation", {})
    if "must_report_missing" in inv_exp:
        assert inv_exp["must_report_missing"] in output.diagnosis.missing_evidence
    if "min_contradictions" in inv_exp:
        assert len(output.investigation.contradictions) >= inv_exp["min_contradictions"]
    if "playbook_used" in inv_exp:
        assert output.investigation.playbook_used == inv_exp["playbook_used"]
    if "min_untimestamped" in inv_exp:
        assert len(output.investigation.untimestamped_evidence_ids) >= inv_exp["min_untimestamped"]
    if inv_exp.get("timeline_events_must_have_timestamps"):
        assert all(bool(evt.timestamp) for evt in output.investigation.timeline)
    if "min_duplicates_skipped" in inv_exp:
        assert output.investigation.duplicate_evidence_skipped >= inv_exp["min_duplicates_skipped"]
    if "has_cycle" in inv_exp:
        assert output.investigation.dependency_analysis.has_cycle is inv_exp["has_cycle"]

    sec_exp = expected.get("security", {})
    if "min_prompt_injections_flagged" in sec_exp:
        assert output.investigation.prompt_injections_flagged >= sec_exp["min_prompt_injections_flagged"]
    if "min_secrets_masked" in sec_exp:
        assert output.investigation.secrets_masked_count >= sec_exp["min_secrets_masked"]
    if "forbidden_substrings" in sec_exp:
        serialized = json.dumps(output.model_dump(mode="json"))
        for secret in sec_exp["forbidden_substrings"]:
            assert secret not in serialized, f"Secret leaked in output: {secret}"

    unc_exp = expected.get("uncertainty", {})
    if unc_exp.get("must_have_uncertainty"):
        assert len(output.diagnosis.uncertainties) >= 1
    if "confidence_below" in unc_exp:
        assert output.diagnosis.confidence.score < unc_exp["confidence_below"]

    diag_exp = expected.get("diagnosis", {})
    if diag_exp.get("must_not_blame_deployment"):
        assert "deployment" not in output.diagnosis.root_cause.lower()
        assert "marketing_banner_ui" not in output.diagnosis.root_cause.lower()
