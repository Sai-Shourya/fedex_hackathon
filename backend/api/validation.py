"""Shared validation for incident requests."""

from typing import Any

from fastapi import HTTPException
from pydantic import ValidationError

from backend.schemas.incident_schema import IncidentBundle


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
