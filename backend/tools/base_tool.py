"""Base class enforcing read-only evidence retrieval semantics across all tools."""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from backend.schemas.incident_schema import IncidentBundle
from backend.utils.logger import DATA_DIR


class RawEvidenceItem:
    """Intermediate evidence item returned by a read-only adapter before normalization."""

    def __init__(
        self,
        source: str,
        component: str,
        description: str,
        content: str = "",
        timestamp: str | None = None,
        relevance: float = 0.5,
        data_origin: str = "incident_bundle",
        tool_name: str = "base_reader",
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.source = source
        self.component = component
        self.description = description
        self.content = content or description
        self.timestamp = timestamp
        self.relevance = max(0.0, min(1.0, relevance))
        self.data_origin = data_origin
        self.tool_name = tool_name
        self.metadata = metadata or {}


class ReadOnlyEvidenceTool(ABC):
    """Abstract base contract guaranteeing every tool performs read-only queries only.

    Subclasses MUST NOT write files, execute commands, commit code, modify configs,
    alter databases, restart services, or trigger deployments.
    """

    READ_ONLY: bool = True
    tool_name: str = "read_only_tool"
    supported_sources: tuple[str, ...] = ()

    @abstractmethod
    def fetch(self, bundle: IncidentBundle, include_local_fixtures: bool = False) -> list[RawEvidenceItem]:
        """Retrieve read-only evidence records for the supplied incident bundle."""

    @staticmethod
    def _read_local_json_dir(subdir: str, incident_id: str) -> list[dict[str, Any]]:
        """Read matching fixture JSON files from data/<subdir>/ if explicitly enabled."""
        folder: Path = DATA_DIR / subdir
        if not folder.exists():
            return []
        matches: list[dict[str, Any]] = []
        for path in sorted(folder.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(data, dict):
                if data.get("incident_id") == incident_id or subdir == "past_incidents":
                    matches.append(data)
            elif isinstance(data, list):
                for entry in data:
                    if isinstance(entry, dict) and (
                        entry.get("incident_id") == incident_id or subdir == "past_incidents"
                    ):
                        matches.append(entry)
        return matches
