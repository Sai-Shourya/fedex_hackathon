"""Incident ingestion, JSON upload, stats, and sample fixture endpoints."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from pydantic import ValidationError

from backend.api.dependencies import get_incident_service
from backend.schemas.incident_schema import IncidentBundle
from backend.services.incident_service import IncidentService

router = APIRouter(prefix="/api", tags=["Incidents"])


def _format_validation_errors(exc: ValidationError) -> list[dict[str, str]]:
    return [
        {
            "field": ".".join(str(p) for p in err.get("loc", [])),
            "message": err.get("msg", "Invalid value"),
            "type": err.get("type", "validation_error"),
        }
        for err in exc.errors()
    ]


@router.post("/incidents", status_code=status.HTTP_201_CREATED)
def create_incident(
    payload: dict[str, Any],
    service: IncidentService = Depends(get_incident_service),
) -> dict[str, Any]:
    """Validate and store an incoming incident bundle JSON."""
    try:
        bundle = IncidentBundle.model_validate(payload)
    except ValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"error": "Invalid incident JSON schema", "details": _format_validation_errors(exc)},
        ) from exc
    return service.ingest_bundle(bundle)


@router.post("/incidents/upload", status_code=status.HTTP_201_CREATED)
async def upload_incident_file(
    file: UploadFile = File(...),
    service: IncidentService = Depends(get_incident_service),
) -> dict[str, Any]:
    """Accept an uploaded .json incident bundle file and validate it."""
    raw_bytes = await file.read()
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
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

    # Support fixture wrapper objects containing {"input": {...}}
    candidate = payload["input"] if isinstance(payload.get("input"), dict) and "incident_id" not in payload else payload
    try:
        bundle = IncidentBundle.model_validate(candidate)
    except ValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"error": "Invalid incident JSON schema", "details": _format_validation_errors(exc)},
        ) from exc

    summary = service.ingest_bundle(bundle)
    return {"incident": summary, "bundle": bundle.model_dump(mode="json")}


@router.get("/incidents")
def list_incidents(service: IncidentService = Depends(get_incident_service)) -> dict[str, Any]:
    """List all processed and ingested incidents."""
    items = service.list_incidents()
    return {"count": len(items), "incidents": items}


@router.get("/incidents/stats/summary")
def dashboard_stats(service: IncidentService = Depends(get_incident_service)) -> dict[str, Any]:
    """Return aggregate KPIs, severity counts, and failure-class distribution."""
    return service.get_stats()


@router.get("/incidents/{incident_id}")
def get_incident(
    incident_id: str,
    service: IncidentService = Depends(get_incident_service),
) -> dict[str, Any]:
    """Retrieve stored raw incident bundle JSON."""
    bundle = service.get_bundle(incident_id)
    if bundle is None:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
    return bundle


@router.get("/samples")
def list_samples(service: IncidentService = Depends(get_incident_service)) -> dict[str, Any]:
    """List available normal and special JSON test fixtures for the dashboard selector."""
    items = service.list_sample_fixtures()
    return {"count": len(items), "samples": items}


@router.get("/samples/{category}/{filename}")
def get_sample(
    category: str,
    filename: str,
    service: IncidentService = Depends(get_incident_service),
) -> dict[str, Any]:
    """Fetch a specific sample fixture JSON (extracts `input` if wrapped)."""
    data = service.get_sample_fixture(category, filename)
    if data is None:
        raise HTTPException(status_code=404, detail=f"Sample fixture '{category}/{filename}' not found.")
    return data
