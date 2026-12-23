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

    @staticmethod
    def _sample_paths():
        """Only expose JSON files directly inside real sample directories."""
        root = TEST_DATA_DIR.resolve()
        if not root.is_dir():
            return
        for folder in sorted(root.iterdir()):
            if not folder.is_dir() or folder.resolve() != folder:
                continue
            for path in sorted(folder.iterdir()):
                if path.suffix.lower() == ".json" and path.is_file() and path.resolve() == path:
                    yield path

    @staticmethod
    def _read_sample(path: Path) -> dict[str, Any] | None:
        try:
            raw = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            return None
        return raw if isinstance(raw, dict) else None

    def list_sample_fixtures(self) -> list[dict[str, Any]]:
        items = []
        for path in self._sample_paths():
            raw = self._read_sample(path)
            metadata = raw or {}
            items.append({
                "category": path.parent.name,
                "filename": path.name,
                "test_case_id": str(metadata.get("test_case_id") or path.stem),
                "test_case_name": str(metadata.get("test_case_name") or path.stem),
                "description": str(metadata.get("description") or ""),
                "is_malformed_test": raw is None or bool(metadata.get("is_malformed_test")),
            })
        return items

    def get_sample_fixture(self, category: str, filename: str) -> dict[str, Any] | None:
        for path in self._sample_paths():
            if (path.parent.name, path.name) == (category, filename):
                return self._read_sample(path)
        return None


incident_service = IncidentService()
