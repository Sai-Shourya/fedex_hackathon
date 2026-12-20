"""Diagnosis retrieval and report formatting service."""

from __future__ import annotations

from typing import Any

from backend.db.repository import incident_repository


class DiagnosisService:
    """Read-only retrieval of structured diagnosis JSON and Markdown reports."""

    def get_diagnosis(self, incident_id: str) -> dict[str, Any] | None:
        return incident_repository.get_diagnosis(incident_id)

    def get_report(self, incident_id: str) -> dict[str, Any] | None:
        diag = incident_repository.get_diagnosis(incident_id)
        if diag is None:
            return None
        return {
            "incident_id": incident_id,
            "format": "markdown",
            "report": diag.get("human_readable_report", ""),
            "confidence": diag.get("diagnosis", {}).get("confidence", {}),
            "classification_status": diag.get("detection", {}).get("classification_status"),
        }


diagnosis_service = DiagnosisService()
