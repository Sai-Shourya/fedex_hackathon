"""Incident Detection Agent: validates signals, detects real vs false alarm, classifies, and scores severity."""

from __future__ import annotations

from backend.analysis.classification import failure_classifier
from backend.analysis.correlation import alert_correlator
from backend.analysis.severity import severity_assessor
from backend.investigation.dependency_tracer import dependency_tracer
from backend.investigation.evidence_collector import CollectionResult, evidence_collector
from backend.schemas.diagnosis_schema import DetectionResult
from backend.schemas.evidence_schema import EvidenceRecord
from backend.schemas.incident_schema import IncidentBundle
from backend.security.secret_masker import secret_masker


class DetectionAgent:
    """Distinguishes confirmed/suspected incidents from false alarms and insufficient telemetry."""

    def detect(
        self,
        bundle: IncidentBundle,
        initial_evidence: list[EvidenceRecord] | None = None,
    ) -> tuple[DetectionResult, CollectionResult, list[str]]:
        tools_called: list[str] = []

        # Collect initial read-only telemetry if caller hasn't already gathered it
        if initial_evidence is None:
            col = evidence_collector.collect(bundle, requested_sources=None, include_local_fixtures=True)
            evidence = col.evidence
            tools_called.extend(col.tools_called)
        else:
            evidence = initial_evidence
            col = CollectionResult(evidence=evidence)

        # 1. Correlate multiple alerts (S06 & S07)
        alert_groups, unrelated_detected = alert_correlator.group_alerts(bundle)
        for group in alert_groups:
            group.alert_messages = [secret_masker.mask_text(message).masked_text for message in group.alert_messages]
        primary_alert = bundle.primary_alert()

        # 2. Trace dependencies to identify true first affected component
        dep_analysis = dependency_tracer.analyze(bundle, evidence, anchor_component=primary_alert.component)
        first_affected = dep_analysis.first_affected_component or primary_alert.component

        # 3. Determine whether signals represent a real incident vs false alarm vs insufficient info
        failure_evidence = [ev for ev in evidence if self._is_failure_signal(ev)]
        healthy_evidence = [ev for ev in evidence if self._is_explicitly_healthy(ev)]
        has_runtime_telemetry = any(
            ev.source in {"error_logs", "application_logs", "metrics", "pipeline_execution_history", "source_data"}
            for ev in evidence
        )
        has_any_evidence = bool(evidence)

        classification_status: str
        is_incident: bool
        reasoning_parts: list[str] = []

        if not has_any_evidence:
            classification_status = "insufficient_information"
            is_incident = False
            reasoning_parts.append(
                "No supporting telemetry (logs, metrics, pipeline runs, or change records) was supplied to verify the alert."
            )
        elif not failure_evidence and healthy_evidence:
            classification_status = "false_alarm"
            is_incident = False
            reasoning_parts.append(
                f"Alert reported on '{primary_alert.component}', but {len(healthy_evidence)} retrieved "
                "telemetry record(s) show healthy status with zero failure indicators."
            )
        elif not failure_evidence and not has_runtime_telemetry:
            classification_status = "insufficient_information"
            is_incident = False
            reasoning_parts.append(
                "Only contextual metadata/change records were present without runtime failure evidence."
            )
        elif len(failure_evidence) >= 2 or any(
            ev.source in {"error_logs", "pipeline_execution_history"} and ev.relevance >= 0.9
            for ev in failure_evidence
        ):
            classification_status = "confirmed"
            is_incident = True
            reasoning_parts.append(
                f"Confirmed by {len(failure_evidence)} failure evidence record(s) across "
                f"{', '.join(sorted({e.source for e in failure_evidence}))}."
            )
        elif failure_evidence:
            classification_status = "suspected"
            is_incident = True
            reasoning_parts.append(
                f"Supported by {len(failure_evidence)} partial failure indicator(s); additional verification recommended."
            )
        else:
            classification_status = "false_alarm"
            is_incident = False
            reasoning_parts.append("Available evidence records do not indicate an active failure.")

        if unrelated_detected:
            reasoning_parts.append(
                f"Detected {len(alert_groups)} separate alert groups; unrelated alerts were NOT merged."
            )
        elif len(bundle.all_alerts()) > 1:
            reasoning_parts.append(
                f"Correlated {len(bundle.all_alerts())} related alert(s) into a single incident group."
            )

        if first_affected and first_affected != primary_alert.component:
            reasoning_parts.append(
                f"Upstream dependency tracing shifted first affected component from '{primary_alert.component}' "
                f"to '{first_affected}'."
            )

        # 4. Classify failure domain
        cls_outcome = failure_classifier.classify(bundle, evidence)
        if classification_status in {"false_alarm", "insufficient_information"} and cls_outcome.used_fallback:
            failure_class = "unknown_fallback"
            display_name = "None / Unclassified" if classification_status == "false_alarm" else cls_outcome.display_name
        else:
            failure_class = cls_outcome.failure_class
            display_name = cls_outcome.display_name

        # 5. Assess severity transparently
        sev_outcome = severity_assessor.assess(bundle, classification_status, evidence, dep_analysis)

        # 6. Describe business impact grounded in alert + affected downstream scope
        business_impact = self._derive_business_impact(bundle, classification_status, dep_analysis.affected_components)

        supporting_ids = [ev.evidence_id for ev in (failure_evidence or healthy_evidence)[:6]]
        detection = DetectionResult(
            is_incident=is_incident,
            classification_status=classification_status,  # type: ignore[arg-type]
            failure_class=failure_class,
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
        return detection, col, list(dict.fromkeys(tools_called))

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
        return any(
            k in text
            for k in (
                "schema validation failed",
                "missing field",
                "permission denied",
                "access denied",
                "rate limit",
                "429",
                "503",
                "service unavailable",
                "column not found",
                "unknown column",
                "exception",
                "stack trace",
                "duplicate",
                "corrupt",
                "timed out",
                "connection refused",
                "oomkilled",
            )
        )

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
