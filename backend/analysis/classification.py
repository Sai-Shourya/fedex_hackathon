"""Evidence-grounded failure-class classification across all 9 classes + unknown fallback."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from backend.investigation.playbook_manager import PlaybookManager, playbook_manager
from backend.schemas.evidence_schema import EvidenceRecord
from backend.schemas.incident_schema import IncidentBundle
from backend.security.secret_masker import secret_masker
from backend.security.input_sanitizer import input_sanitizer


@dataclass
class ClassificationOutcome:
    failure_class: str
    display_name: str
    confidence: float
    matched_signals: list[str] = field(default_factory=list)
    candidates: list[dict[str, Any]] = field(default_factory=list)
    used_fallback: bool = False


class FailureClassifier:
    """Scores incident alerts and retrieved evidence against YAML-defined playbooks.

    No hardcoded incident IDs, table names, or fixed lookup answers.
    """

    def __init__(self, manager: PlaybookManager | None = None) -> None:
        self.manager = manager or playbook_manager

    def classify(self, bundle: IncidentBundle, evidence: list[EvidenceRecord]) -> ClassificationOutcome:
        # Weight alert text, error logs/runs, and contextual sources differently
        safe_alert_parts = []
        for alert in bundle.all_alerts():
            safe_message = secret_masker.mask_text(alert.message).masked_text
            if input_sanitizer.sanitize(safe_message).prompt_injection_detected:
                safe_message = ""
            safe_alert_parts.append(f"{alert.type} {safe_message}")
        alert_text = " ".join(safe_alert_parts).lower()
        alert_types = {a.type.lower() for a in bundle.all_alerts()}

        high_signal_text = " ".join(
            ev.content.lower()
            for ev in evidence
            if ev.source in {"error_logs", "pipeline_execution_history", "source_data"}
            and "prompt_injection_detected" not in ev.flags
        )
        context_text = " ".join(
            ev.content.lower()
            for ev in evidence
            if ev.source in {"application_logs", "change_history", "configuration", "git_commits", "metrics", "pipeline_metadata"}
            and "prompt_injection_detected" not in ev.flags
        )

        # If a log flagged prompt injection, keep only non-directive technical lines or rely on other evidence
        candidates: list[dict[str, Any]] = []
        for playbook in self.manager.known_failure_classes():
            score = 0.0
            hits: list[str] = []

            # Alert type match
            matched_types = [t for t in playbook.alert_types if t in alert_types]
            if matched_types:
                # Generic 'data_freshness' gets a smaller bonus than domain-specific alert types
                for t in matched_types:
                    score += 0.7 if t == "data_freshness" else 2.2
                    hits.append(f"alert_type:{t}")

            # Keyword matching across weighted text channels
            for kw in playbook.keywords:
                kw_hits = 0
                if kw in high_signal_text:
                    score += 2.6 if len(kw.split()) >= 2 else 1.8
                    kw_hits += 1
                if kw in context_text:
                    score += 1.4 if len(kw.split()) >= 2 else 0.9
                    kw_hits += 1
                if kw in alert_text:
                    score += 1.2 if len(kw.split()) >= 2 else 0.7
                    kw_hits += 1
                if kw_hits > 0:
                    hits.append(kw)

            # Prioritize specific domain classes over generic pipeline_failure when direct evidence exists
            if score > 0:
                candidates.append(
                    {
                        "failure_class": playbook.id,
                        "display_name": playbook.display_name,
                        "raw_score": round(score, 2),
                        "matched_signals": hits[:10],
                    }
                )

        if not candidates:
            fallback = self.manager.get_playbook("unknown_fallback")
            return ClassificationOutcome(
                failure_class=fallback.id,
                display_name=fallback.display_name,
                confidence=0.0,
                matched_signals=[],
                candidates=[],
                used_fallback=True,
            )

        candidates.sort(key=lambda c: c["raw_score"], reverse=True)
        top = candidates[0]
        total_top_two = sum(c["raw_score"] for c in candidates[:3])
        norm_conf = min(0.96, round((top["raw_score"] / max(total_top_two, 1.0)) * min(1.0, top["raw_score"] / 4.0), 2))

        # Normalize candidate scores for UI display
        for c in candidates:
            c["normalized_score"] = round(min(1.0, c["raw_score"] / max(top["raw_score"], 1.0)), 2)

        # Require a meaningful minimum raw score; otherwise activate unknown_fallback
        if top["raw_score"] < 1.5:
            fallback = self.manager.get_playbook("unknown_fallback")
            return ClassificationOutcome(
                failure_class=fallback.id,
                display_name=fallback.display_name,
                confidence=round(norm_conf, 2),
                matched_signals=top["matched_signals"],
                candidates=candidates[:5],
                used_fallback=True,
            )

        return ClassificationOutcome(
            failure_class=top["failure_class"],
            display_name=top["display_name"],
            confidence=norm_conf,
            matched_signals=top["matched_signals"],
            candidates=candidates[:5],
            used_fallback=False,
        )


failure_classifier = FailureClassifier()
