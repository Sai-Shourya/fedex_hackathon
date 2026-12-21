"""Root Cause Diagnosis Agent: distinguishes symptom, failure, root cause, causal chain, and uncertainty."""

from __future__ import annotations

from backend.analysis.confidence import confidence_calculator
from backend.analysis.evidence_validation import evidence_validator
from backend.llm.provider import LLMRefinementResult, llm_provider
from backend.schemas.diagnosis_schema import (
    DetectionResult,
    InvestigationResult,
    RootCauseDiagnosis,
)
from backend.schemas.evidence_schema import EvidenceRecord
from backend.schemas.incident_schema import IncidentBundle
from backend.security.secret_masker import secret_masker


class DiagnosisAgent:
    """Produces evidence-grounded root-cause diagnosis and honest uncertainty reporting."""

    def diagnose(
        self,
        bundle: IncidentBundle,
        detection: DetectionResult,
        investigation: InvestigationResult,
    ) -> tuple[RootCauseDiagnosis, LLMRefinementResult]:
        primary_alert = bundle.primary_alert()
        evidence = investigation.evidence
        hypotheses = investigation.hypotheses
        dep = investigation.dependency_analysis
        first_comp = dep.first_affected_component or detection.first_affected_component or primary_alert.component

        symptom = secret_masker.mask_text(primary_alert.message).masked_text
        alert_evidence_ids = [
            ev.evidence_id for ev in evidence
            if ev.source == "alert_signal" and ev.component == primary_alert.component
        ]
        missing_evidence = self._identify_missing_evidence(bundle, investigation)
        uncertainties: list[str] = []

        # Track security & data-integrity advisories explicitly
        if investigation.prompt_injections_flagged > 0:
            uncertainties.append(
                f"{investigation.prompt_injections_flagged} evidence item(s) contained suspected prompt-injection "
                "instructions; directives were ignored and treated strictly as untrusted data."
            )
        if investigation.contradictions:
            for contra in investigation.contradictions:
                uncertainties.append(f"Contradiction: {contra.description}")
        if dep.has_cycle:
            uncertainties.append(
                f"Dependency graph contains {len(dep.cycles_detected)} cycle(s); traversal was bounded safely."
            )
        if investigation.untimestamped_evidence_ids:
            uncertainties.append(
                f"{len(investigation.untimestamped_evidence_ids)} evidence record(s) lacked timestamps and were "
                "excluded from chronological ordering without fabricating dates."
            )

        # Case 1: False alarm
        if detection.classification_status == "false_alarm":
            supporting_ids = [ev.evidence_id for ev in evidence[:5]]
            conf = confidence_calculator.calculate(
                classification_status="false_alarm",
                evidence=evidence,
                hypotheses=hypotheses,
                contradictions=investigation.contradictions,
                missing_evidence=missing_evidence,
                used_fallback_class=False,
            )
            diag = RootCauseDiagnosis(
                symptom=symptom,
                immediate_failure="No active failure confirmed in retrieved telemetry",
                root_cause="Alert appears to be a false alarm; observed logs, runs, or metrics indicate healthy operation.",
                downstream_consequences=[],
                causal_chain=[
                    f"Alert '{primary_alert.type}' fired for '{primary_alert.component}'",
                    "Retrieved telemetry showed healthy status with no failure corroboration",
                    "Incident classified as false alarm pending any new error signals",
                ],
                confidence=conf,
                evidence_ids=supporting_ids,
                claim_evidence={"symptom": alert_evidence_ids, "immediate_failure": supporting_ids, "root_cause": supporting_ids, "causal_chain": supporting_ids},
                missing_evidence=missing_evidence,
                uncertainties=uncertainties,
            )
            self._apply_validation(detection, investigation, diag)
            return diag, LLMRefinementResult(used_llm=False, model_name=llm_provider.describe_mode()[0], llm_mode=llm_provider.describe_mode()[1])

        # Case 2: Insufficient information
        if detection.classification_status == "insufficient_information":
            supporting_ids = [ev.evidence_id for ev in evidence[:5]]
            conf = confidence_calculator.calculate(
                classification_status="insufficient_information",
                evidence=evidence,
                hypotheses=hypotheses,
                contradictions=investigation.contradictions,
                missing_evidence=missing_evidence,
                used_fallback_class=True,
            )
            diag = RootCauseDiagnosis(
                symptom=symptom,
                immediate_failure="Unable to verify immediate failure due to missing runtime evidence",
                root_cause="Insufficient evidence to determine a root cause without speculating.",
                downstream_consequences=[],
                causal_chain=[
                    f"Alert '{primary_alert.type}' received for '{primary_alert.component}'",
                    "Required runtime telemetry (logs, metrics, or pipeline runs) is missing or empty",
                    "Diagnosis halted honestly with low confidence",
                ],
                confidence=conf,
                evidence_ids=supporting_ids,
                claim_evidence={"symptom": alert_evidence_ids, "immediate_failure": supporting_ids, "root_cause": supporting_ids, "causal_chain": supporting_ids},
                missing_evidence=missing_evidence or ["logs", "metrics", "pipeline_runs"],
                uncertainties=uncertainties + ["Additional telemetry is required before root cause can be established."],
            )
            self._apply_validation(detection, investigation, diag)
            return diag, LLMRefinementResult(used_llm=False, model_name=llm_provider.describe_mode()[0], llm_mode=llm_provider.describe_mode()[1])

        # Case 3: Confirmed / Suspected Incident
        supported_hyps = [h for h in hypotheses if h.status == "supported"]
        inconclusive_hyps = [h for h in hypotheses if h.status == "inconclusive"]
        used_fallback = investigation.playbook_used == "unknown_fallback"

        immediate_failure = self._extract_immediate_failure(first_comp, evidence, primary_alert.message)
        root_cause, rc_evidence_ids = self._synthesize_root_cause(
            first_comp=first_comp,
            failure_class=detection.failure_class,
            evidence=evidence,
            supported_hyps=supported_hyps,
            inconclusive_hyps=inconclusive_hyps,
            contradictions_present=bool(investigation.contradictions),
            used_fallback=used_fallback,
        )

        # Ensure competing supported hypotheses surface honest uncertainty
        if len(supported_hyps) > 1 and (
            abs(supported_hyps[0].score - supported_hyps[1].score) <= 0.22
            or len(supported_hyps) >= 3
        ):
            uncertainties.append(
                f"Multiple competing hypotheses remain plausible ({len(supported_hyps)} supported): "
                f"'{supported_hyps[0].description}' and '{supported_hyps[1].description}'."
            )
        if not supported_hyps:
            uncertainties.append("No hypothesis reached full multi-source verification; root cause remains tentative.")
        if used_fallback:
            uncertainties.append(
                "Failure signature did not match any of the 9 known playbooks; generic fallback investigation was applied."
            )

        # Downstream consequences grounded in dependency graph
        downstream_nodes = [c for c in dep.downstream_dependencies.get(first_comp, []) if c != first_comp]
        downstream_consequences = [
            f"Component '{node}' is downstream of '{first_comp}' and potentially degraded or stale."
            for node in downstream_nodes
        ]
        if primary_alert.component != first_comp and primary_alert.component not in downstream_nodes:
            downstream_consequences.append(f"Alert surfaced on '{primary_alert.component}': {symptom}")

        causal_chain = self._build_causal_chain(
            first_comp=first_comp,
            primary_alert_comp=primary_alert.component,
            symptom=symptom,
            immediate_failure=immediate_failure,
            root_cause=root_cause,
            evidence=evidence,
            rc_evidence_ids=rc_evidence_ids,
            downstream_nodes=downstream_nodes,
        )

        # Optional modular LLM narrative refinement (validated strictly against retrieved IDs)
        llm_res = llm_provider.refine_diagnosis(
            incident_id=bundle.incident_id,
            failure_class=detection.failure_class,
            symptom=symptom,
            draft_root_cause=root_cause,
            evidence=evidence,
            hypotheses=hypotheses,
        )
        if llm_res.used_llm:
            if llm_res.root_cause_override:
                root_cause = llm_res.root_cause_override
                rc_evidence_ids = list(dict.fromkeys(llm_res.evidence_ids))
            if llm_res.immediate_failure_override:
                immediate_failure = llm_res.immediate_failure_override
        elif llm_res.warning:
            uncertainties.append(llm_res.warning)

        conf = confidence_calculator.calculate(
            classification_status=detection.classification_status,
            evidence=evidence,
            hypotheses=hypotheses,
            contradictions=investigation.contradictions,
            missing_evidence=missing_evidence,
            used_fallback_class=used_fallback,
        )

        diag = RootCauseDiagnosis(
            symptom=symptom,
            immediate_failure=immediate_failure,
            root_cause=root_cause,
            downstream_consequences=downstream_consequences,
            causal_chain=causal_chain,
            confidence=conf,
            evidence_ids=list(dict.fromkeys(rc_evidence_ids)),
            claim_evidence={
                "symptom": alert_evidence_ids,
                "immediate_failure": list(dict.fromkeys(rc_evidence_ids)),
                "root_cause": list(dict.fromkeys(rc_evidence_ids)),
                "causal_chain": list(dict.fromkeys(rc_evidence_ids)),
            },
            missing_evidence=missing_evidence,
            uncertainties=uncertainties,
        )
        self._apply_validation(detection, investigation, diag)
        return diag, llm_res

    def suggest_additional_sources(
        self,
        investigation: InvestigationResult,
        diagnosis: RootCauseDiagnosis,
        already_fetched_all: bool,
    ) -> tuple[bool, list[str], str]:
        """Decide whether a controlled follow-up investigation iteration is warranted."""
        if already_fetched_all:
            return False, [], ""
        if diagnosis.confidence.score >= 0.72 and not investigation.contradictions:
            return False, [], ""

        present_sources = {ev.source for ev in investigation.evidence}
        secondary_sources = [
            s for s in ("git_commits", "configuration", "change_history", "source_data", "pipeline_metadata", "past_incidents")
            if s not in present_sources
        ]
        if secondary_sources:
            reason = (
                f"Confidence is {diagnosis.confidence.score:.2f} ({diagnosis.confidence.level}); "
                f"expanding investigation to additional sources: {', '.join(secondary_sources)}"
            )
            return True, secondary_sources, reason
        return False, [], ""

    @staticmethod
    def _identify_missing_evidence(bundle: IncidentBundle, investigation: InvestigationResult) -> list[str]:
        missing = list(investigation.missing_sources)
        if not bundle.logs and not bundle.error_logs and "logs" not in missing:
            missing.append("logs")
        if not bundle.metrics and "metrics" not in missing:
            missing.append("metrics")
        if not bundle.pipeline_runs and "pipeline_runs" not in missing:
            missing.append("pipeline_runs")
        if not bundle.change_history and not bundle.git_commits:
            missing.append("change_history_or_git_commits")
        if not bundle.configurations:
            missing.append("configurations")
        # Return core missing sources prominently first
        return list(dict.fromkeys(missing))

    @staticmethod
    def _extract_immediate_failure(first_comp: str, evidence: list[EvidenceRecord], fallback_msg: str) -> str:
        # Prefer error logs or failed pipeline runs on the first affected component
        for ev in evidence:
            if "prompt_injection_detected" in ev.flags:
                continue
            if ev.source == "error_logs" and ev.component == first_comp:
                return f"Component '{first_comp}' logged error: {ev.description}"
        for ev in evidence:
            if "prompt_injection_detected" in ev.flags:
                continue
            if ev.source == "pipeline_execution_history" and ev.metadata.get("failed"):
                return f"Pipeline failure observed on '{ev.component}': {ev.description}"
        for ev in evidence:
            if "prompt_injection_detected" in ev.flags:
                continue
            if ev.source == "error_logs":
                return f"Component '{ev.component}' logged error: {ev.description}"
        for ev in evidence:
            if "prompt_injection_detected" in ev.flags:
                continue
            if ev.source == "source_data" and ev.metadata.get("has_anomaly"):
                return f"Source data anomaly detected on '{ev.component}': {ev.description}"
        for ev in evidence:
            if "prompt_injection_detected" in ev.flags:
                continue
            if ev.source == "metrics" and ev.metadata.get("breached"):
                return f"Operational metric breached on '{ev.component}': {ev.description}"
        return f"Observed failure condition on '{first_comp}': {fallback_msg}"

    @staticmethod
    def _synthesize_root_cause(
        first_comp: str,
        failure_class: str,
        evidence: list[EvidenceRecord],
        supported_hyps: list,
        inconclusive_hyps: list,
        contradictions_present: bool,
        used_fallback: bool,
    ) -> tuple[str, list[str]]:
        if used_fallback and not supported_hyps:
            ev_ids = [e.evidence_id for e in evidence[:4] if e.relevance >= 0.7] or [e.evidence_id for e in evidence[:2]]
            return (
                f"Unclassified anomaly originating on '{first_comp}'. Evidence does not match a known failure class; "
                "root cause remains undetermined pending deeper domain telemetry.",
                ev_ids,
            )

        if contradictions_present and (not supported_hyps or supported_hyps[0].score < 0.65):
            ev_ids = [e.evidence_id for e in evidence[:5]]
            return (
                f"Conflicting telemetry observed for '{first_comp}'; cannot establish a high-confidence root cause "
                "until contradictions across evidence sources are resolved.",
                ev_ids,
            )

        if supported_hyps:
            top = supported_hyps[0]
            # Anchor root cause description with concrete retrieved change/commit/source/error evidence
            detail_parts: list[str] = [top.description]
            cited = list(top.evidence_ids)
            ev_by_id = {e.evidence_id: e for e in evidence}

            for src_pref in ("change_history", "git_commits", "source_data", "configuration", "error_logs"):
                matching = [ev_by_id[eid] for eid in cited if eid in ev_by_id and ev_by_id[eid].source == src_pref]
                if matching:
                    detail_parts.append(f"Key evidence ({matching[0].evidence_id}): {matching[0].description}")
                    break

            if len(supported_hyps) > 1 and abs(supported_hyps[0].score - supported_hyps[1].score) <= 0.12:
                detail_parts.append(
                    f"Competing unresolved hypothesis: {supported_hyps[1].description}"
                )
                cited.extend(supported_hyps[1].evidence_ids[:2])

            return " — ".join(detail_parts), list(dict.fromkeys(cited))

        if inconclusive_hyps:
            top = inconclusive_hyps[0]
            ev_ids = list(top.evidence_ids) or [e.evidence_id for e in evidence[:3]]
            return (
                f"Tentative root cause (inconclusive): {top.description}. "
                "Available evidence is insufficient for definitive confirmation.",
                ev_ids,
            )

        ev_ids = [e.evidence_id for e in evidence[:3]]
        return (
            f"Root cause on '{first_comp}' could not be conclusively verified from the available evidence.",
            ev_ids,
        )

    @staticmethod
    def _build_causal_chain(
        first_comp: str,
        primary_alert_comp: str,
        symptom: str,
        immediate_failure: str,
        root_cause: str,
        evidence: list[EvidenceRecord],
        rc_evidence_ids: list[str],
        downstream_nodes: list[str],
    ) -> list[str]:
        chain: list[str] = []
        ev_by_id = {e.evidence_id: e for e in evidence}

        # Leading change/commit/config/source event if cited
        leading = [
            ev_by_id[eid] for eid in rc_evidence_ids
            if eid in ev_by_id and ev_by_id[eid].source in {"change_history", "git_commits", "configuration", "source_data"}
        ]
        if leading:
            chain.append(f"{leading[0].description} [{leading[0].evidence_id}]")
        else:
            chain.append(root_cause.split(" — ")[0])

        chain.append(immediate_failure)
        if downstream_nodes:
            chain.append(
                f"Failure propagated downstream from '{first_comp}' to: {', '.join(downstream_nodes[:5])}"
            )
        chain.append(f"Observed symptom on '{primary_alert_comp}': {symptom}")
        return list(dict.fromkeys(chain))

    @staticmethod
    def _apply_validation(
        detection: DetectionResult,
        investigation: InvestigationResult,
        diagnosis: RootCauseDiagnosis,
    ) -> None:
        report = evidence_validator.validate(detection, investigation, diagnosis)
        diagnosis.validation_passed = report.passed
        diagnosis.validation_warnings = report.warnings
        if report.invalid_evidence_ids:
            valid_ids = {ev.evidence_id for ev in investigation.evidence}
            diagnosis.evidence_ids = [eid for eid in diagnosis.evidence_ids if eid in valid_ids]


diagnosis_agent = DiagnosisAgent()
