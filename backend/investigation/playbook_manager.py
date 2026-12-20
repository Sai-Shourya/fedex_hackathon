"""Configuration-driven failure-class playbook registry."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from backend.utils.logger import load_yaml_config


@dataclass
class HypothesisTemplate:
    id_suffix: str
    description: str
    evidence_signals: list[str] = field(default_factory=list)
    expected_sources: list[str] = field(default_factory=list)
    priority: int = 1


@dataclass
class Playbook:
    id: str
    display_name: str
    description: str
    keywords: list[str] = field(default_factory=list)
    alert_types: list[str] = field(default_factory=list)
    relevant_evidence_sources: list[str] = field(default_factory=list)
    initial_checks: list[str] = field(default_factory=list)
    hypothesis_templates: list[HypothesisTemplate] = field(default_factory=list)
    dependency_checks: list[str] = field(default_factory=list)
    fallback_eligible: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "display_name": self.display_name,
            "description": self.description,
            "keywords": self.keywords,
            "alert_types": self.alert_types,
            "relevant_evidence_sources": self.relevant_evidence_sources,
            "initial_checks": self.initial_checks,
            "dependency_checks": self.dependency_checks,
            "hypothesis_templates": [
                {
                    "id_suffix": h.id_suffix,
                    "description": h.description,
                    "evidence_signals": h.evidence_signals,
                    "expected_sources": h.expected_sources,
                    "priority": h.priority,
                }
                for h in self.hypothesis_templates
            ],
        }


class PlaybookManager:
    """Loads failure-class playbooks from YAML and supports runtime extensibility."""

    def __init__(self, config_filename: str = "failure_classes.yaml") -> None:
        self._playbooks: dict[str, Playbook] = {}
        self._load(config_filename)

    def _load(self, config_filename: str) -> None:
        raw = load_yaml_config(config_filename)
        for entry in raw.get("playbooks", []):
            templates = [
                HypothesisTemplate(
                    id_suffix=t["id_suffix"],
                    description=t["description"],
                    evidence_signals=[str(s).lower() for s in t.get("evidence_signals", [])],
                    expected_sources=[str(src) for src in t.get("expected_sources", [])],
                    priority=int(t.get("priority", 1)),
                )
                for t in entry.get("hypothesis_templates", [])
            ]
            playbook = Playbook(
                id=str(entry["id"]),
                display_name=str(entry.get("display_name", entry["id"])),
                description=str(entry.get("description", "")),
                keywords=[str(k).lower() for k in entry.get("keywords", [])],
                alert_types=[str(a).lower() for a in entry.get("alert_types", [])],
                relevant_evidence_sources=[str(src) for src in entry.get("relevant_evidence_sources", [])],
                initial_checks=entry.get("initial_checks", []),
                hypothesis_templates=templates,
                dependency_checks=entry.get("dependency_checks", []),
                fallback_eligible=bool(entry.get("fallback_eligible", True)),
            )
            self._playbooks[playbook.id] = playbook

    def register_playbook(self, playbook: Playbook) -> None:
        """Dynamically register a new failure-class playbook without altering engine code."""
        self._playbooks[playbook.id] = playbook

    def get_playbook(self, failure_class: str) -> Playbook:
        """Return matching playbook or `unknown_fallback` for unfamiliar classes."""
        if failure_class in self._playbooks:
            return self._playbooks[failure_class]
        if "unknown_fallback" in self._playbooks:
            return self._playbooks["unknown_fallback"]
        return Playbook(
            id="unknown_fallback",
            display_name="Unknown / Unclassified Failure (Fallback)",
            description="Generic fallback investigation playbook.",
            relevant_evidence_sources=[
                "error_logs",
                "application_logs",
                "metrics",
                "pipeline_execution_history",
                "change_history",
                "configuration",
                "git_commits",
                "source_data",
                "pipeline_metadata",
                "dependencies",
                "past_incidents",
            ],
        )

    def list_playbooks(self) -> list[Playbook]:
        return list(self._playbooks.values())

    def known_failure_classes(self) -> list[Playbook]:
        return [p for p in self._playbooks.values() if p.id != "unknown_fallback"]


playbook_manager = PlaybookManager()
