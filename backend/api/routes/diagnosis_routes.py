"""Diagnosis JSON, human-readable report, and platform health endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from backend.api.dependencies import get_diagnosis_service
from backend.db.database import get_db_status
from backend.investigation.playbook_manager import playbook_manager
from backend.llm.provider import llm_provider
from backend.services.diagnosis_service import DiagnosisService
from backend.utils.logger import get_settings

router = APIRouter(prefix="/api", tags=["Diagnosis"])


@router.get("/incidents/{incident_id}/diagnosis")
def get_diagnosis(
    incident_id: str,
    service: DiagnosisService = Depends(get_diagnosis_service),
) -> dict[str, Any]:
    """Return full structured Round 1 diagnosis JSON."""
    diag = service.get_diagnosis(incident_id)
    if diag is None:
        raise HTTPException(status_code=404, detail=f"No diagnosis found for '{incident_id}'.")
    return diag


@router.get("/incidents/{incident_id}/report")
def get_report(
    incident_id: str,
    service: DiagnosisService = Depends(get_diagnosis_service),
) -> dict[str, Any]:
    """Return human-readable Markdown report derived from the exact same DiagnosisOutput."""
    report = service.get_report(incident_id)
    if report is None:
        raise HTTPException(status_code=404, detail=f"No report found for '{incident_id}'.")
    return report


@router.get("/health")
def health_check() -> dict[str, Any]:
    """Platform health endpoint exposing PostgreSQL status, LLM mode, and read-only enforcement."""
    settings = get_settings()
    model_name, llm_mode = llm_provider.describe_mode()
    db_status = get_db_status()
    return {
        "status": "ok",
        "round": "round_1",
        "read_only_enforced": True,
        "database": db_status,
        "llm": {
            "provider": settings.llm_provider,
            "model_name": model_name,
            "mode": llm_mode,
        },
        "playbooks_registered": len(playbook_manager.known_failure_classes()),
        "fallback_playbook_available": True,
        "prompt_version": settings.prompt_version,
    }
