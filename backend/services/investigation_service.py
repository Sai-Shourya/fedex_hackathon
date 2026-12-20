"""Investigation orchestration service."""

from __future__ import annotations

from typing import Any

from backend.agents.orchestrator import incident_orchestrator
from backend.db.repository import incident_repository
from backend.investigation.playbook_manager import playbook_manager
from backend.schemas.diagnosis_schema import DiagnosisOutput
from backend.schemas.incident_schema import IncidentBundle
from backend.utils.logger import load_yaml_config


class InvestigationService:
    """Runs the Round 1 agentic pipeline and persists results."""

    def run_full_workflow(self, bundle: IncidentBundle) -> DiagnosisOutput:
        output = incident_orchestrator.run(bundle)
        incident_repository.save_diagnosis(bundle, output)
        return output

    def run_for_stored_incident(self, incident_id: str) -> DiagnosisOutput | None:
        raw_bundle = incident_repository.get_bundle(incident_id)
        if raw_bundle is None:
            return None
        bundle = IncidentBundle.model_validate(raw_bundle)
        return self.run_full_workflow(bundle)

    def get_trace(self, incident_id: str) -> list[dict[str, Any]] | None:
        diag = incident_repository.get_diagnosis(incident_id)
        if diag is None:
            return None
        return diag.get("investigation", {}).get("trace", [])

    def get_evidence(self, incident_id: str) -> list[dict[str, Any]] | None:
        diag = incident_repository.get_diagnosis(incident_id)
        if diag is None:
            return None
        return diag.get("investigation", {}).get("evidence", [])

    def list_playbooks(self) -> list[dict[str, Any]]:
        return [pb.to_dict() for pb in playbook_manager.list_playbooks()]

    def get_severity_rules(self) -> dict[str, Any]:
        return load_yaml_config("severity_rules.yaml")


investigation_service = InvestigationService()
