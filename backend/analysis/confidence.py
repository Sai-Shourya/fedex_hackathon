"""Honest, evidence-grounded confidence calculation."""

from __future__ import annotations

from backend.schemas.diagnosis_schema import ConfidenceAssessment
from backend.schemas.evidence_schema import ContradictionRecord, EvidenceRecord, HypothesisRecord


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
