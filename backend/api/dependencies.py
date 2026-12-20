"""FastAPI route dependency helpers."""

from __future__ import annotations

from backend.services.diagnosis_service import DiagnosisService, diagnosis_service
from backend.services.incident_service import IncidentService, incident_service
from backend.services.investigation_service import InvestigationService, investigation_service


def get_incident_service() -> IncidentService:
    return incident_service


def get_investigation_service() -> InvestigationService:
    return investigation_service


def get_diagnosis_service() -> DiagnosisService:
    return diagnosis_service
