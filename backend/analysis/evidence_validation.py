"""Post-diagnosis evidence grounding and security validation checks."""

from __future__ import annotations

from dataclasses import dataclass, field

from backend.schemas.diagnosis_schema import DetectionResult, InvestigationResult, RootCauseDiagnosis
from backend.security.secret_masker import secret_masker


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
