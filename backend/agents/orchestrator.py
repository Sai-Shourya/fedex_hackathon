"""Agent Orchestrator coordinating the complete Round 1 read-only workflow.

Implements bounded investigation loops (iteration + execution-time guardrails) and
renders the human-readable report directly from the structured DiagnosisOutput.
"""

from __future__ import annotations

import time

from backend.agents.detection_agent import detection_agent
from backend.agents.diagnosis_agent import diagnosis_agent
from backend.agents.investigation_agent import investigation_agent
from backend.schemas.diagnosis_schema import (
    DiagnosisOutput,
    ExecutionMetadata,
    InvestigationResult,
    Round2Hooks,
)
from backend.schemas.incident_schema import IncidentBundle
from backend.utils.logger import get_logger, get_settings
from backend.utils.time_utils import utc_now_iso

logger = get_logger(__name__)


def build_human_readable_report(output: DiagnosisOutput) -> str:
    """Render a concise Markdown incident report strictly from DiagnosisOutput."""
    det = output.detection
    inv = output.investigation
    diag = output.diagnosis
    meta = output.execution_metadata

    lines = [
        f"# Incident Diagnosis Report — {output.incident_id}",
        "",
        "## 1. Detection Summary",
        f"- **Status:** {det.classification_status.replace('_', ' ').title()}",
        f"- **Confirmed Incident:** {'Yes' if det.is_incident else 'No'}",
        f"- **Failure Class:** {det.failure_class_display_name or det.failure_class} (`{det.failure_class}`)",
        f"- **Severity:** {det.severity.upper()} (score: {det.severity_score}/100)",
        f"- **First Affected Component:** `{det.first_affected_component or 'unknown'}`",
        f"- **Business Impact:** {det.business_impact}",
        f"- **Reasoning:** {det.detection_reasoning}",
        "",
        "## 2. Root Cause Diagnosis",
        f"- **Observed Symptom:** {diag.symptom}",
        f"- **Immediate Failure:** {diag.immediate_failure}",
        f"- **Root Cause:** {diag.root_cause}",
        f"- **Confidence:** {diag.confidence.level.upper()} ({diag.confidence.score:.2f}) — {diag.confidence.explanation}",
        f"- **Supporting Evidence IDs:** {', '.join(diag.evidence_ids) if diag.evidence_ids else 'None'}",
        "",
        "### Causal Chain",
    ]
    for idx, step in enumerate(diag.causal_chain, start=1):
        lines.append(f"{idx}. {step}")

    if diag.downstream_consequences:
        lines.extend(["", "### Downstream Consequences"])
        for item in diag.downstream_consequences:
            lines.append(f"- {item}")

    if diag.missing_evidence:
        lines.extend(["", "### Missing Evidence"])
        for item in diag.missing_evidence:
            lines.append(f"- {item}")

    if diag.uncertainties:
        lines.extend(["", "### Uncertainties & Advisories"])
        for item in diag.uncertainties:
            lines.append(f"- {item}")

    lines.extend(["", "## 3. Hypotheses Evaluated"])
    for hyp in inv.hypotheses:
        ev_str = ", ".join(hyp.evidence_ids) if hyp.evidence_ids else "none"
        lines.append(f"- **{hyp.hypothesis_id} [{hyp.status.upper()}]** ({hyp.score:.2f}): {hyp.description} — Evidence: {ev_str}")

    if inv.timeline:
        lines.extend(["", "## 4. Reconstructed Timeline"])
        for evt in inv.timeline:
            ev_str = ", ".join(evt.evidence_ids)
            lines.append(f"- `{evt.timestamp}` — **{evt.component}** ({evt.source}): {evt.event} [{ev_str}]")

    if inv.untimestamped_evidence_ids:
        lines.extend([
            "",
            f"*Untimestamped evidence preserved without fabricated timestamps:* {', '.join(inv.untimestamped_evidence_ids)}",
        ])

    lines.extend([
        "",
        "## 5. Execution Metadata",
        f"- **Tools Called:** {', '.join(meta.tools_called) or 'none'}",
        f"- **Investigation Iterations:** {meta.investigation_iterations}",
        f"- **Execution Time:** {meta.execution_time_seconds:.4f}s",
        f"- **Model / Mode:** `{meta.model_name}` (`{meta.llm_mode}`)",
        f"- **Read-Only Enforced:** {'Yes' if meta.read_only_enforced else 'No'}",
        f"- **Prompt / Config Version:** `{meta.prompt_version}`",
        "",
        "> **Round 1 Scope Notice:** This platform operates strictly read-only. Automated remediation and human-approval workflows are deferred to Round 2.",
    ])
    return "\n".join(lines)


class IncidentOrchestrator:
    """Runs Detection -> Investigation (bounded loops) -> Diagnosis -> Validation -> Report."""

    def __init__(self) -> None:
        self.settings = get_settings()

    def run(self, bundle: IncidentBundle) -> DiagnosisOutput:
        start_time = time.perf_counter()
        all_tools: list[str] = []

        # Stage 1: Observe & Detect
        detection, initial_col, det_tools = detection_agent.detect(bundle)
        all_tools.extend(det_tools)

        # Stage 2: Investigate + Stage 3: Diagnose with controlled follow-up loop
        max_iters = max(1, int(self.settings.max_investigation_iterations))
        max_seconds = max(1.0, float(self.settings.max_investigation_seconds))

        investigation: InvestigationResult | None = None
        diagnosis = None
        llm_res = None
        iteration = 0
        fetched_all_sources = False

        while iteration < max_iters:
            iteration += 1
            elapsed = time.perf_counter() - start_time
            if iteration > 1 and elapsed >= max_seconds:
                logger.info(
                    "Investigation loop stopped due to time guardrail",
                    extra={"extra_fields": {"incident_id": bundle.incident_id, "elapsed": round(elapsed, 2)}},
                )
                break

            extra_sources = None
            loop_reason = None
            if iteration > 1 and investigation is not None and diagnosis is not None:
                should_loop, extra_sources, loop_reason = diagnosis_agent.suggest_additional_sources(
                    investigation, diagnosis, fetched_all_sources
                )
                if not should_loop:
                    iteration -= 1  # No additional iteration actually executed
                    break
                fetched_all_sources = True

            # Seed iteration 1 with already-collected initial evidence and its security/dedup counters
            seeded_result = investigation
            if iteration == 1:
                seeded_result = InvestigationResult(
                    evidence=initial_col.evidence,
                    duplicate_evidence_skipped=initial_col.duplicate_skipped,
                    prompt_injections_flagged=initial_col.prompt_injections_flagged,
                    secrets_masked_count=initial_col.secrets_masked_count,
                    missing_sources=initial_col.missing_sources,
                )

            investigation, inv_tools = investigation_agent.investigate(
                bundle=bundle,
                detection=detection,
                iteration=iteration,
                existing_result=seeded_result,
                requested_extra_sources=extra_sources,
                loop_reason=loop_reason,
            )
            all_tools.extend(inv_tools)

            # Sync detection's first_affected_component if investigation refined it
            if investigation.dependency_analysis.first_affected_component:
                detection.first_affected_component = investigation.dependency_analysis.first_affected_component

            # Stage 3: Diagnose & validate evidence grounding
            diagnosis, llm_res = diagnosis_agent.diagnose(bundle, detection, investigation)

            # Early exit if false alarm / insufficient telemetry (nothing to gain from extra loop)
            if detection.classification_status in {"false_alarm", "insufficient_information"}:
                break
            if iteration >= max_iters or fetched_all_sources:
                break
            # Check if follow-up is even needed before looping again
            should_loop, _, _ = diagnosis_agent.suggest_additional_sources(
                investigation, diagnosis, fetched_all_sources
            )
            if not should_loop:
                break

        assert investigation is not None and diagnosis is not None and llm_res is not None
        exec_seconds = round(time.perf_counter() - start_time, 4)
        data_origins = sorted({ev.data_origin for ev in investigation.evidence})

        metadata = ExecutionMetadata(
            tools_called=list(dict.fromkeys(all_tools)),
            investigation_iterations=iteration,
            execution_time_seconds=exec_seconds,
            model_name=llm_res.model_name,
            llm_mode=llm_res.llm_mode,
            prompt_version=self.settings.prompt_version,
            random_seed=self.settings.llm_random_seed,
            token_usage=llm_res.token_usage,
            read_only_enforced=True,
            data_origins_used=data_origins,
            timestamp=utc_now_iso(),
        )

        output = DiagnosisOutput(
            incident_id=bundle.incident_id,
            detection=detection,
            investigation=investigation,
            diagnosis=diagnosis,
            execution_metadata=metadata,
            round2_hooks=Round2Hooks(),
        )
        output.human_readable_report = build_human_readable_report(output)
        return output


incident_orchestrator = IncidentOrchestrator()
