"""Incident API and shared input validation."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, File, HTTPException, UploadFile, status
from pydantic import ValidationError

from backend.agents.orchestrator import incident_orchestrator
from backend.config import get_settings, load_yaml_config
from backend.db.database import get_db_status
from backend.db.repository import incident_repository
from backend.investigation.playbook_manager import playbook_manager
from backend.llm import llm_provider
from backend.samples import get_sample_fixture, list_sample_fixtures
from backend.schemas import DiagnosisOutput, IncidentBundle


def _format_validation_errors(exc: ValidationError) -> list[dict[str, str]]:
    return [
        {
            "field": ".".join(str(p) for p in err.get("loc", [])),
            "message": err.get("msg", "Invalid value"),
            "type": err.get("type", "validation_error"),
        }
        for err in exc.errors()
    ]


def parse_incident(payload: dict[str, Any]) -> IncidentBundle:
    """Accept a direct incident or an input wrapper without using expected results."""
    if "incident_id" not in payload and isinstance(payload.get("input"), dict):
        payload = payload["input"]
    try:
        return IncidentBundle.model_validate(payload)
    except ValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"error": "Invalid incident JSON schema", "details": _format_validation_errors(exc)},
        ) from exc


router = APIRouter(prefix="/api")


def _investigate(bundle: IncidentBundle) -> DiagnosisOutput:
    output = incident_orchestrator.run(bundle)
    incident_repository.save_diagnosis(bundle, output)
    return output


@router.post("/incidents", status_code=status.HTTP_201_CREATED, tags=["Incidents"])
def create_incident(
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Validate and store an incoming incident bundle JSON."""
    bundle = parse_incident(payload)
    return incident_repository.save_incident_bundle(bundle)


@router.post("/incidents/upload", status_code=status.HTTP_201_CREATED, tags=["Incidents"])
async def upload_incident_file(
    file: UploadFile = File(...),
) -> dict[str, Any]:
    """Accept an uploaded .json incident bundle file and validate it."""
    raw_bytes = await file.read()
    try:
        payload = json.loads(raw_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": "Malformed JSON file", "message": str(exc)},
        ) from exc

    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=422,
            detail={"error": "Root JSON element must be an object"},
        )

    bundle = parse_incident(payload)
    summary = incident_repository.save_incident_bundle(bundle)
    return {"incident": summary, "bundle": bundle.model_dump(mode="json")}


@router.get("/incidents", tags=["Incidents"])
def list_incidents() -> dict[str, Any]:
    """List all processed and ingested incidents."""
    items = incident_repository.list_incidents()
    return {"count": len(items), "incidents": items}


@router.get("/incidents/stats/summary", tags=["Incidents"])
def dashboard_stats() -> dict[str, Any]:
    """Return aggregate KPIs, severity counts, and failure-class distribution."""
    return incident_repository.get_dashboard_stats()


@router.get("/incidents/{incident_id}", tags=["Incidents"])
def get_incident(incident_id: str) -> dict[str, Any]:
    """Retrieve stored raw incident bundle JSON."""
    bundle = incident_repository.get_bundle(incident_id)
    if bundle is None:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
    return bundle


@router.get("/samples", tags=["Incidents"])
def list_samples() -> dict[str, Any]:
    """List available JSON samples for the dashboard selector."""
    items = list_sample_fixtures()
    return {"count": len(items), "samples": items}


@router.get("/samples/{category}/{filename}", tags=["Incidents"])
def get_sample(
    category: str,
    filename: str,
) -> dict[str, Any]:
    """Fetch a specific sample fixture JSON."""
    data = get_sample_fixture(category, filename)
    if data is None:
        raise HTTPException(status_code=404, detail=f"Sample fixture '{category}/{filename}' not found.")
    return data


@router.post("/investigate", tags=["Investigation"])
def investigate_bundle(
    payload: dict[str, Any],
) -> dict[str, Any]:
    """One-shot endpoint: validate incident JSON, run full Round 1 workflow, persist & return DiagnosisOutput."""
    bundle = parse_incident(payload)
    output = _investigate(bundle)
    return output.model_dump(mode="json")


@router.post("/incidents/{incident_id}/investigate", tags=["Investigation"])
def investigate_stored_incident(incident_id: str) -> dict[str, Any]:
    """Trigger (or re-run) the Round 1 investigation workflow for a previously ingested incident."""
    bundle = parse_incident(get_incident(incident_id))
    return _investigate(bundle).model_dump(mode="json")


@router.get("/incidents/{incident_id}/trace", tags=["Investigation"])
def get_investigation_trace(incident_id: str) -> dict[str, Any]:
    """Return recorded investigation steps, loops, tool calls, and decisions."""
    trace = get_diagnosis(incident_id).get("investigation", {}).get("trace", [])
    return {"incident_id": incident_id, "steps": trace}


@router.get("/incidents/{incident_id}/evidence", tags=["Investigation"])
def get_incident_evidence(incident_id: str) -> dict[str, Any]:
    """Return all masked, read-only evidence records collected for an incident."""
    evidence = get_diagnosis(incident_id).get("investigation", {}).get("evidence", [])
    return {"incident_id": incident_id, "count": len(evidence), "evidence": evidence}


@router.get("/playbooks", tags=["Investigation"])
def list_playbooks() -> dict[str, Any]:
    """Return all registered failure-class investigation playbooks."""
    playbooks = [pb.to_dict() for pb in playbook_manager.list_playbooks()]
    return {"count": len(playbooks), "playbooks": playbooks}


@router.get("/config/severity-rules", tags=["Investigation"])
def get_severity_rules() -> dict[str, Any]:
    """Return active transparent severity scoring criteria."""
    return load_yaml_config("severity_rules.yaml")


@router.get("/incidents/{incident_id}/diagnosis", tags=["Diagnosis"])
def get_diagnosis(incident_id: str) -> dict[str, Any]:
    """Return full structured Round 1 diagnosis JSON."""
    diag = incident_repository.get_diagnosis(incident_id)
    if diag is None:
        raise HTTPException(status_code=404, detail=f"No diagnosis found for '{incident_id}'.")
    return diag


@router.get("/incidents/{incident_id}/report", tags=["Diagnosis"])
def get_report(incident_id: str) -> dict[str, Any]:
    """Return human-readable Markdown report derived from the exact same DiagnosisOutput."""
    diag = get_diagnosis(incident_id)
    return {
        "incident_id": incident_id,
        "format": "markdown",
        "report": diag.get("human_readable_report", ""),
        "confidence": diag.get("diagnosis", {}).get("confidence", {}),
        "classification_status": diag.get("detection", {}).get("classification_status"),
    }


@router.get("/health", tags=["Diagnosis"])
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
