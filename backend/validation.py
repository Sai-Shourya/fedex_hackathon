"""Estimate confidence and check the diagnosis against evidence."""

from __future__ import annotations

from dataclasses import dataclass, field

from backend.schemas import (
    ConfidenceAssessment,
    ContradictionRecord,
    DetectionResult,
    EvidenceRecord,
    HypothesisRecord,
    InvestigationResult,
    RootCauseDiagnosis,
)
from backend.security import secret_masker


class ConfidenceCalculator:
    """Computes calibrated diagnostic confidence accounting for evidence quality and uncertainty."""

    def calculate(
        self,
        classification_status: str,
        evidence: list[EvidenceRecord],
        hypotheses: list[HypothesisRecord],
        contradictions: list[ContradictionRecord],
        missing_evidence: list[str],
        used_fallback_class: bool,
    ) -> ConfidenceAssessment:
        factors: dict[str, object] = {}

        if classification_status == "false_alarm":
            base = 0.72 if evidence else 0.45
            penalty = 0.1 * len(contradictions)
            score = round(max(0.25, min(0.9, base - penalty)), 2)
            factors["mode"] = "false_alarm_assessment"
            factors["contradictions"] = len(contradictions)
            return ConfidenceAssessment(
                score=score,
                level=self._to_level(score),
                explanation=(
                    "Available operational evidence shows no confirmed failure, indicating a probable false alarm."
                    if evidence
                    else "No failure evidence was present; confidence is moderate due to limited telemetry."
                ),
                factors=factors,
            )

        if classification_status == "insufficient_information":
            score = round(min(0.35, 0.12 + 0.05 * len(evidence)), 2)
            factors["mode"] = "insufficient_information"
            return ConfidenceAssessment(
                score=score,
                level="low",
                explanation="Insufficient evidence retrieved to establish a reliable root cause.",
                factors=factors,
            )

        supported = [h for h in hypotheses if h.status == "supported"]
        inconclusive = [h for h in hypotheses if h.status == "inconclusive"]
        unique_sources = {ev.source for ev in evidence}
        untimestamped_count = sum(1 for ev in evidence if "missing_timestamp" in ev.flags)

        score = 0.30
        if evidence:
            score += min(0.24, 0.06 * len(evidence))
        score += min(0.22, 0.055 * len(unique_sources))
        if supported:
            score += min(0.20, 0.12 + 0.04 * len(supported[0].evidence_ids))

        # Penalties for honest uncertainty
        penalties: dict[str, float] = {}
        if contradictions:
            p = min(0.32, 0.18 * len(contradictions))
            score -= p
            penalties["contradictions"] = round(-p, 2)
        if missing_evidence:
            p = min(0.24, 0.06 * len(missing_evidence))
            score -= p
            penalties["missing_evidence"] = round(-p, 2)
        if used_fallback_class:
            score -= 0.18
            penalties["unknown_failure_class"] = -0.18
        if len(supported) > 1 and (
            abs(supported[0].score - supported[1].score) <= 0.22 or len(supported) >= 3
        ):
            # Competing plausible hypotheses -> reduce certainty honestly
            score -= 0.12
            penalties["competing_hypotheses"] = -0.12
        if not supported:
            score -= 0.22
            penalties["no_supported_hypothesis"] = -0.22
        if untimestamped_count > 0 and evidence:
            ratio = untimestamped_count / len(evidence)
            if ratio > 0.4:
                score -= 0.08
                penalties["missing_timestamps"] = -0.08

        score = round(max(0.10, min(0.96, score)), 2)
        level = self._to_level(score)

        factors = {
            "evidence_count": len(evidence),
            "source_diversity": len(unique_sources),
            "supported_hypotheses": len(supported),
            "inconclusive_hypotheses": len(inconclusive),
            "contradictions": len(contradictions),
            "missing_evidence_count": len(missing_evidence),
            "used_fallback_class": used_fallback_class,
            "penalties": penalties,
        }

        reasons: list[str] = []
        if supported:
            reasons.append(
                f"{len(evidence)} evidence record(s) across {len(unique_sources)} source(s) support the diagnosis"
            )
        else:
            reasons.append("no single hypothesis achieved strong multi-source verification")
        if contradictions:
            reasons.append(f"{len(contradictions)} contradiction(s) lowered confidence")
        if missing_evidence:
            reasons.append(f"missing telemetry ({', '.join(missing_evidence[:3])}) limits certainty")
        if used_fallback_class:
            reasons.append("failure signature did not match a known playbook (fallback used)")
        if len(supported) > 1 and abs(supported[0].score - supported[1].score) <= 0.12:
            reasons.append("multiple competing hypotheses remain plausible")

        return ConfidenceAssessment(
            score=score,
            level=level,
            explanation="; ".join(reasons).capitalize() + ".",
            factors=factors,
        )

    @staticmethod
    def _to_level(score: float) -> str:
        if score >= 0.75:
            return "high"
        if score >= 0.45:
            return "medium"
        return "low"


confidence_calculator = ConfidenceCalculator()


@dataclass
class EvidenceValidationReport:
    passed: bool
    warnings: list[str] = field(default_factory=list)
    invalid_evidence_ids: list[str] = field(default_factory=list)
    unmasked_secrets_found: bool = False


class EvidenceValidator:
    """Verifies every claim references actually retrieved evidence and no secrets leak."""

    def validate(
        self,
        detection: DetectionResult,
        investigation: InvestigationResult,
        diagnosis: RootCauseDiagnosis,
    ) -> EvidenceValidationReport:
        valid_ids = {ev.evidence_id for ev in investigation.evidence}
        invalid_ids: list[str] = []
        warnings: list[str] = []

        # 1. Check all evidence references in diagnosis
        for eid in diagnosis.evidence_ids:
            if eid not in valid_ids:
                invalid_ids.append(eid)
        for claim, ids in diagnosis.claim_evidence.items():
            if not ids:
                warnings.append(f"Diagnosis claim '{claim}' has no evidence citation.")
            for eid in ids:
                if eid not in valid_ids:
                    invalid_ids.append(eid)
        required_claims = {"symptom", "immediate_failure", "root_cause"}
        if diagnosis.causal_chain:
            required_claims.add("causal_chain")
        missing_claims = required_claims - set(diagnosis.claim_evidence)
        for claim in sorted(missing_claims):
            warnings.append(f"Diagnosis claim '{claim}' has no citation mapping.")

        # 2. Check evidence references in detection, hypotheses, timeline, contradictions
        for eid in detection.supporting_evidence_ids:
            if eid not in valid_ids:
                invalid_ids.append(eid)
        for hyp in investigation.hypotheses:
            for eid in hyp.evidence_ids + hyp.contradicting_evidence_ids:
                if eid not in valid_ids:
                    invalid_ids.append(eid)
        for evt in investigation.timeline:
            for eid in evt.evidence_ids:
                if eid not in valid_ids:
                    invalid_ids.append(eid)
        for con in investigation.contradictions:
            for eid in con.evidence_ids:
                if eid not in valid_ids:
                    invalid_ids.append(eid)

        invalid_ids = sorted(set(invalid_ids))
        if invalid_ids:
            warnings.append(f"Removed or flagged fabricated/unknown evidence IDs: {', '.join(invalid_ids)}")

        # 3. Verify no unmasked secrets leaked into diagnosis text or evidence content
        secret_leak = False
        fields_to_check = [
            diagnosis.symptom,
            diagnosis.immediate_failure,
            diagnosis.root_cause,
            *diagnosis.causal_chain,
            *diagnosis.downstream_consequences,
            *diagnosis.uncertainties,
            detection.business_impact,
            detection.detection_reasoning,
            *(message for group in detection.alert_groups for message in group.alert_messages),
            *(ev.content for ev in investigation.evidence),
            *(ev.description for ev in investigation.evidence),
            *(str(ev.metadata) for ev in investigation.evidence),
        ]
        for text in fields_to_check:
            if secret_masker.has_unmasked_secret(text):
                secret_leak = True
                warnings.append("Potential unmasked sensitive pattern detected in output.")
                break

        # 4. Ensure timeline events never lack timestamps
        for evt in investigation.timeline:
            if not evt.timestamp:
                warnings.append("Timeline event encountered without a valid timestamp.")

        # 5. Surface prompt-injection advisory
        if investigation.prompt_injections_flagged > 0:
            warnings.append(
                f"{investigation.prompt_injections_flagged} evidence record(s) contained prompt-injection "
                "instructions and were treated strictly as untrusted data."
            )

        uncited_claim = bool(missing_claims) or any(not ids for ids in diagnosis.claim_evidence.values())
        passed = not invalid_ids and not secret_leak and not uncited_claim
        return EvidenceValidationReport(
            passed=passed,
            warnings=warnings,
            invalid_evidence_ids=invalid_ids,
            unmasked_secrets_found=secret_leak,
        )


evidence_validator = EvidenceValidator()
