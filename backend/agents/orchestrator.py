"""Agent Orchestrator coordinating the complete Round 1 read-only workflow.

Implements bounded investigation loops (iteration + execution-time guardrails) and
renders the human-readable report directly from the structured DiagnosisOutput.
"""

from __future__ import annotations

import time
from collections import Counter

from backend.agents.detection_agent import detection_agent
from backend.agents.diagnosis_agent import diagnosis_agent
from backend.agents.investigation_agent import investigation_agent
from backend.config import get_logger, get_settings, utc_now_iso
from backend.schemas import (
    DiagnosisOutput,
    ExecutionMetadata,
    IncidentBundle,
    InvestigationResult,
)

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

    sections = [
        ("Downstream Consequences", diag.downstream_consequences),
        ("Missing Evidence", diag.missing_evidence),
        ("Uncertainties & Advisories", diag.uncertainties),
    ]
    for title, items in sections:
        if items:
            lines.extend(["", f"### {title}"])
            for item in items:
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
        f"- **Evidence tool calls:** {meta.tool_calls}",
        f"- **Model requests:** {meta.model_calls}",
        f"- **Tokens:** {meta.token_usage or ('unreported' if meta.model_calls else 0)}",
        f"- **CPU seconds:** {meta.cpu_seconds}",
        f"- **Investigation Iterations:** {meta.investigation_iterations}",
        f"- **Execution Time:** {meta.execution_time_seconds:.4f}s",
        f"- **Model / Mode:** `{meta.model_name}` (`{meta.llm_mode}`)",
        f"- **Read-Only Enforced:** {'Yes' if meta.read_only_enforced else 'No'}",
        f"- **Prompt / Config Version:** `{meta.prompt_version}`",
        "",
        "> **Round 1 Scope Notice:** This report ends at diagnosis. It does not propose or apply remediation and does not implement an approval workflow.",
    ])
    return "\n".join(lines)


class IncidentOrchestrator:
    """Runs Detection -> Investigation (bounded loops) -> Diagnosis -> Validation -> Report."""

    def __init__(self) -> None:
        self.settings = get_settings()

    def run(self, bundle: IncidentBundle) -> DiagnosisOutput:
        start_time = time.perf_counter()
        cpu_start = time.process_time()
        model_calls = 0
        tokens = Counter()
        # 1. Detect the incident. Reuse the evidence already collected here.
        detection, initial, tools = detection_agent.detect(bundle)
        all_tools = list(tools)
        investigation = InvestigationResult(
            evidence=initial.evidence,
            duplicate_evidence_skipped=initial.duplicate_skipped,
            prompt_injections_flagged=initial.prompt_injections_flagged,
            secrets_masked_count=initial.secrets_masked_count,
            missing_sources=initial.missing_sources,
        )

        # 2. Investigate and diagnose. A follow-up reuses the previous result.
        max_iters = max(1, self.settings.max_investigation_iterations)
        max_seconds = max(1.0, self.settings.max_investigation_seconds)
        extra_sources = None
        loop_reason = None
        for iteration in range(1, max_iters + 1):
            investigation, inv_tools = investigation_agent.investigate(
                bundle=bundle,
                detection=detection,
                iteration=iteration,
                existing_result=investigation,
                requested_extra_sources=extra_sources,
                loop_reason=loop_reason,
            )
            all_tools.extend(inv_tools)

            # Sync detection's first_affected_component if investigation refined it
            if investigation.dependency_analysis.first_affected_component:
                detection.first_affected_component = investigation.dependency_analysis.first_affected_component

            # Stage 3: Diagnose & validate evidence grounding
            diagnosis, llm_res = diagnosis_agent.diagnose(bundle, detection, investigation)

            model_calls += int(llm_res.attempted)
            tokens.update(llm_res.token_usage or {})

            # Stop when another pass cannot bring in new evidence.
            if detection.classification_status in {"false_alarm", "insufficient_information"}:
                break
            if iteration == max_iters or extra_sources:
                break
            should_loop, extra_sources, loop_reason = diagnosis_agent.suggest_additional_sources(
                investigation, diagnosis, already_fetched_all=False
            )
            if not should_loop:
                break
            if time.perf_counter() - start_time >= max_seconds:
                logger.info("Investigation time limit reached for %s", bundle.incident_id)
                break

        # 3. Build both reports from the same results.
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
            token_usage=dict(tokens) or None,
            model_calls=model_calls,
            tool_calls=len(all_tools),
            cpu_seconds=round(time.process_time() - cpu_start, 5),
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
        )
        output.human_readable_report = build_human_readable_report(output)
        return output


incident_orchestrator = IncidentOrchestrator()
