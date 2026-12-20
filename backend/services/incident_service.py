"""Incident ingestion, validation, listing, and sample fixture service."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from backend.db.repository import incident_repository
from backend.schemas.incident_schema import IncidentBundle
from backend.utils.logger import TEST_DATA_DIR


class IncidentService:
    """Handles incident persistence, validation, dashboard stats, and fixture loading."""

    def ingest_bundle(self, bundle: IncidentBundle) -> dict[str, Any]:
        return incident_repository.save_incident_bundle(bundle)

    def get_bundle(self, incident_id: str) -> dict[str, Any] | None:
        return incident_repository.get_bundle(incident_id)

    def list_incidents(self) -> list[dict[str, Any]]:
        return incident_repository.list_incidents()

    def get_stats(self) -> dict[str, Any]:
        return incident_repository.get_dashboard_stats()

    def list_sample_fixtures(self) -> list[dict[str, Any]]:
        """List all normal (N01-N09) and special (S01-S16) JSON test fixtures."""
        items: list[dict[str, Any]] = []
        for category in ("normal", "special"):
            folder: Path = TEST_DATA_DIR / category
            if not folder.exists():
                continue
            for path in sorted(folder.glob("*.json")):
                try:
                    raw = json.loads(path.read_text(encoding="utf-8"))
                    items.append(
                        {
                            "category": category,
                            "filename": path.name,
                            "test_case_id": raw.get("test_case_id", path.stem),
                            "test_case_name": raw.get("test_case_name", path.stem),
                            "description": raw.get("description", ""),
                            "is_malformed_test": bool(raw.get("is_malformed_test", False)),
                        }
                    )
                except (OSError, json.JSONDecodeError):
                    items.append(
                        {
                            "category": category,
                            "filename": path.name,
                            "test_case_id": path.stem,
                            "test_case_name": path.stem,
                            "description": "Raw malformed JSON fixture",
                            "is_malformed_test": True,
                        }
                    )
        return items

    def get_sample_fixture(self, category: str, filename: str) -> dict[str, Any] | None:
        if category not in {"normal", "special"}:
            return None
        # Prevent path traversal
        safe_name = Path(filename).name
        target = (TEST_DATA_DIR / category / safe_name).resolve()
        expected_parent = (TEST_DATA_DIR / category).resolve()
        if target.parent != expected_parent or not target.exists():
            return None
        return json.loads(target.read_text(encoding="utf-8"))


incident_service = IncidentService()
