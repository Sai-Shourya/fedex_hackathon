"""Incident Detection Agent: validates signals, detects real vs false alarm, classifies, and scores severity."""

from __future__ import annotations

from backend.analysis import alert_correlator, failure_classifier, severity_assessor
from backend.investigation.dependency_tracer import dependency_tracer
from backend.investigation.evidence_collector import CollectionResult, evidence_collector
from backend.schemas import DetectionResult, EvidenceRecord, IncidentBundle
from backend.security import secret_masker


class DetectionAgent:
    """Distinguishes confirmed/suspected incidents from false alarms and insufficient telemetry."""

    def detect(
        self,
        bundle: IncidentBundle,
        initial_evidence: list[EvidenceRecord] | None = None,
    ) -> tuple[DetectionResult, CollectionResult, list[str]]:
        if initial_evidence is None:
            collection = evidence_collector.collect(bundle, requested_sources=None, include_local_fixtures=True)
        else:
            collection = CollectionResult(evidence=initial_evidence)
        evidence = collection.evidence

        # 1. Correlate multiple alerts (S06 & S07)
        alert_groups, unrelated_detected = alert_correlator.group_alerts(bundle)
        for group in alert_groups:
            group.alert_messages = [secret_masker.mask_text(message).masked_text for message in group.alert_messages]
        primary_alert = bundle.primary_alert()

        # 2. Trace dependencies to identify true first affected component
        dep_analysis = dependency_tracer.analyze(bundle, evidence, anchor_component=primary_alert.component)
        first_affected = dep_analysis.first_affected_component or primary_alert.component

        # 3. Decide whether the alert has enough evidence.
        failures = [item for item in evidence if self._is_failure_signal(item)]
        healthy = [item for item in evidence if self._is_explicitly_healthy(item)]
        classification_status, reason = self._decide_status(evidence, failures, healthy)
        is_incident = classification_status in {"confirmed", "suspected"}
        reasoning_parts = [reason]
        if unrelated_detected:
            reasoning_parts.append(f"Kept {len(alert_groups)} unrelated groups separate.")
        elif len(bundle.all_alerts()) > 1:
            reasoning_parts.append(f"Grouped {len(bundle.all_alerts())} related alerts.")
        if first_affected != primary_alert.component:
            reasoning_parts.append(f"Traced the alert from {primary_alert.component} upstream to {first_affected}.")

        # 4. Match the evidence to a failure class.
        cls_outcome = failure_classifier.classify(bundle, evidence)
        display_name = cls_outcome.display_name
        if classification_status == "false_alarm" and cls_outcome.used_fallback:
            display_name = "None / Unclassified"

        # 5. Assess severity transparently
        sev_outcome = severity_assessor.assess(bundle, classification_status, evidence, dep_analysis)

        # 6. Describe business impact grounded in alert + affected downstream scope
        business_impact = self._derive_business_impact(bundle, classification_status, dep_analysis.affected_components)

        supporting_ids = [ev.evidence_id for ev in (failures or healthy)[:6]]
        detection = DetectionResult(
            is_incident=is_incident,
            classification_status=classification_status,  # type: ignore[arg-type]
            failure_class=cls_outcome.failure_class,
            failure_class_display_name=display_name,
            failure_class_score=cls_outcome.confidence,
            candidate_failure_classes=cls_outcome.candidates,
            severity=sev_outcome.level,  # type: ignore[arg-type]
            severity_score=sev_outcome.score,
            severity_breakdown=sev_outcome.breakdown,
            first_affected_component=first_affected,
            business_impact=business_impact,
            detection_reasoning=" ".join(reasoning_parts),
            supporting_evidence_ids=supporting_ids,
            alert_groups=alert_groups,
            multiple_unrelated_alerts_detected=unrelated_detected,
        )
        return detection, collection, collection.tools_called.copy()

    @staticmethod
    def _decide_status(evidence, failures, healthy):
        """A clear error or two failure signals confirm an incident."""
        if failures:
            strong = any(item.source in {"error_logs", "pipeline_execution_history"}
                         and item.relevance >= 0.9 for item in failures)
            if strong or len(failures) >= 2:
                sources = sorted({item.source for item in failures})
                return "confirmed", f"Found {len(failures)} failure signals in {', '.join(sources)}."
            return "suspected", "One weak failure signal needs confirmation."
        if healthy:
            return "false_alarm", f"{len(healthy)} healthy checks and no failure signals."
        runtime = {"error_logs", "application_logs", "metrics", "pipeline_execution_history", "source_data"}
        if not any(item.source in runtime for item in evidence):
            return "insufficient_information", "No runtime records were available to check the alert."
        return "false_alarm", "Available records show no active failure."

    @staticmethod
    def _is_failure_signal(ev: EvidenceRecord) -> bool:
        if "prompt_injection_detected" in ev.flags:
            return False
        # Never treat a pure prompt injection line claiming false alarm as healthy; check actual signals
        if ev.source == "error_logs":
            level = str(ev.metadata.get("level", "")).upper()
            if level in {"ERROR", "FATAL", "CRITICAL"}:
                return True
        if ev.source == "pipeline_execution_history" and ev.metadata.get("failed"):
            return True
        if ev.source == "metrics" and ev.metadata.get("breached"):
            return True
        if ev.source == "source_data" and ev.metadata.get("has_anomaly"):
            return True
        text = ev.description.lower()
        failure_phrases = (
            "schema validation failed", "missing field", "column not found", "unknown column",
            "permission denied", "access denied", "rate limit", "429", "503", "service unavailable",
            "exception", "stack trace", "duplicate", "corrupt", "timed out", "connection refused", "oomkilled",
        )
        return any(phrase in text for phrase in failure_phrases)

    @staticmethod
    def _is_explicitly_healthy(ev: EvidenceRecord) -> bool:
        if "prompt_injection_detected" in ev.flags:
            return False
        if ev.source == "pipeline_execution_history":
            status = str(ev.metadata.get("status", "")).upper()
            return status in {"SUCCESS", "SUCCEEDED", "COMPLETED", "HEALTHY", "PASSED"}
        if ev.source == "metrics":
            return ev.metadata.get("breached") is False
        if ev.source == "application_logs":
            level = str(ev.metadata.get("level", "")).upper()
            text = ev.description.lower()
            return level == "INFO" and any(
                k in text for k in ("healthy", "completed successfully", "normal", "ok", "no error", "nominal", "fresh")
            )
        return False

    @staticmethod
    def _derive_business_impact(bundle: IncidentBundle, status: str, affected: list[str]) -> str:
        primary = bundle.primary_alert()
        safe_message = secret_masker.mask_text(primary.message).masked_text
        if status == "false_alarm":
            return "No confirmed business impact; operational telemetry appears healthy."
        if status == "insufficient_information":
            return f"Unable to confirm business impact for '{primary.component}' due to missing evidence."
        if bundle.business_impact_hint:
            return secret_masker.mask_text(bundle.business_impact_hint).masked_text
        if primary.business_impact:
            return secret_masker.mask_text(primary.business_impact).masked_text
        env = bundle.platform.environment.lower()
        if len(affected) > 1:
            return (
                f"{env.capitalize()} data flow impacted from '{affected[0]}' through "
                f"{len(affected) - 1} downstream component(s), including '{primary.component}': {safe_message}"
            )
        return f"{env.capitalize()} component '{primary.component}' degraded: {safe_message}"


detection_agent = DetectionAgent()
