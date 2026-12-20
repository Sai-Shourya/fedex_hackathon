"""Investigation execution, trace, evidence, and playbook metadata endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import ValidationError

from backend.api.dependencies import get_investigation_service
from backend.schemas.incident_schema import IncidentBundle
from backend.services.investigation_service import InvestigationService

router = APIRouter(prefix="/api", tags=["Investigation"])


@router.post("/investigate")
def investigate_bundle(
    payload: dict[str, Any],
    service: InvestigationService = Depends(get_investigation_service),
) -> dict[str, Any]:
    """One-shot endpoint: validate incident JSON, run full Round 1 workflow, persist & return DiagnosisOutput."""
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail={"error": "Request body must be a JSON object"})
    candidate = payload["input"] if isinstance(payload.get("input"), dict) and "incident_id" not in payload else payload
    try:
        bundle = IncidentBundle.model_validate(candidate)
    except ValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail={
                "error": "Invalid incident JSON schema",
                "details": [
                    {
                        "field": ".".join(str(p) for p in err.get("loc", [])),
                        "message": err.get("msg", "Invalid value"),
                        "type": err.get("type", "validation_error"),
                    }
                    for err in exc.errors()
                ],
            },
        ) from exc

    output = service.run_full_workflow(bundle)
    return output.model_dump(mode="json")


@router.post("/incidents/{incident_id}/investigate")
def investigate_stored_incident(
    incident_id: str,
    service: InvestigationService = Depends(get_investigation_service),
) -> dict[str, Any]:
    """Trigger (or re-run) the Round 1 investigation workflow for a previously ingested incident."""
    output = service.run_for_stored_incident(incident_id)
    if output is None:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
    return output.model_dump(mode="json")


@router.get("/incidents/{incident_id}/trace")
def get_investigation_trace(
    incident_id: str,
    service: InvestigationService = Depends(get_investigation_service),
) -> dict[str, Any]:
    """Return recorded investigation steps, loops, tool calls, and decisions."""
    trace = service.get_trace(incident_id)
    if trace is None:
        raise HTTPException(status_code=404, detail=f"No investigation trace found for '{incident_id}'.")
    return {"incident_id": incident_id, "steps": trace}


@router.get("/incidents/{incident_id}/evidence")
def get_incident_evidence(
    incident_id: str,
    service: InvestigationService = Depends(get_investigation_service),
) -> dict[str, Any]:
    """Return all masked, read-only evidence records collected for an incident."""
    evidence = service.get_evidence(incident_id)
    if evidence is None:
        raise HTTPException(status_code=404, detail=f"No evidence found for '{incident_id}'.")
    return {"incident_id": incident_id, "count": len(evidence), "evidence": evidence}


@router.get("/playbooks")
def list_playbooks(service: InvestigationService = Depends(get_investigation_service)) -> dict[str, Any]:
    """Return all registered failure-class investigation playbooks."""
    playbooks = service.list_playbooks()
    return {"count": len(playbooks), "playbooks": playbooks}


@router.get("/config/severity-rules")
def get_severity_rules(service: InvestigationService = Depends(get_investigation_service)) -> dict[str, Any]:
    """Return active transparent severity scoring criteria."""
    return service.get_severity_rules()
