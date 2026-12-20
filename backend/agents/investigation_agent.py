"""Investigation Agent: playbook-driven multi-source evidence gathering, hypotheses, timeline, and dependencies."""

from __future__ import annotations

from backend.investigation.dependency_tracer import dependency_tracer
from backend.investigation.evidence_collector import ALL_EXPECTED_SOURCES, evidence_collector
from backend.investigation.hypothesis_engine import hypothesis_engine
from backend.investigation.playbook_manager import playbook_manager
from backend.investigation.timeline_builder import timeline_builder
from backend.schemas.diagnosis_schema import DetectionResult, InvestigationResult
from backend.schemas.evidence_schema import EvidenceRecord, HypothesisRecord, InvestigationTraceStep
from backend.schemas.incident_schema import IncidentBundle
from backend.utils.time_utils import utc_now_iso


class InvestigationAgent:
    """Executes structured, loop-capable read-only investigations."""

    def investigate(
        self,
        bundle: IncidentBundle,
        detection: DetectionResult,
        iteration: int = 1,
        existing_result: InvestigationResult | None = None,
        requested_extra_sources: list[str] | None = None,
        loop_reason: str | None = None,
    ) -> tuple[InvestigationResult, list[str]]:
        playbook = playbook_manager.get_playbook(detection.failure_class)
        trace: list[InvestigationTraceStep] = list(existing_result.trace) if existing_result else []
        existing_evidence: list[EvidenceRecord] = list(existing_result.evidence) if existing_result else []
        prev_hyp_statuses = (
            {h.description: h.status for h in existing_result.hypotheses}
            if existing_result
            else {}
        )
        tools_called: list[str] = []

        # Determine sources for this iteration
        if iteration == 1:
            sources_to_fetch = list(playbook.relevant_evidence_sources) or list(ALL_EXPECTED_SOURCES)
            # Also collect core sources so detection/contradictions see everything relevant
            for core in ("error_logs", "application_logs", "metrics", "pipeline_execution_history", "change_history", "dependencies"):
                if core not in sources_to_fetch:
                    sources_to_fetch.append(core)
            reason = f"Initial investigation using playbook '{playbook.id}' ({len(sources_to_fetch)} sources)"
        else:
            sources_to_fetch = requested_extra_sources or list(ALL_EXPECTED_SOURCES)
            reason = loop_reason or "Follow-up investigation requested to fill evidence gaps"

        # Step 1: Collect evidence through strictly read-only adapters
        col = evidence_collector.collect(
            bundle=bundle,
            requested_sources=sources_to_fetch,
            existing_evidence=existing_evidence,
            include_local_fixtures=True,
        )
        tools_called.extend(col.tools_called)
        all_evidence = existing_evidence + col.evidence

        trace_ev_ids = [ev.evidence_id for ev in (all_evidence if iteration == 1 else col.evidence)]
        trace.append(
            InvestigationTraceStep(
                iteration=iteration,
                stage="evidence_collection",
                action=(
                    f"Queried read-only adapters: {', '.join(col.tools_called) or 'none'} "
                    f"({len(all_evidence)} total records, {len(col.evidence)} newly added)"
                ),
                tool_name=",".join(col.tools_called) or None,
                reason=reason,
                new_evidence_count=len(all_evidence) if iteration == 1 else len(col.evidence),
                evidence_ids=trace_ev_ids,
                hypothesis_changed=False,
                timestamp=utc_now_iso(),
            )
        )

        # Step 2: Trace upstream/downstream dependencies (cycle-safe)
        dep_analysis = dependency_tracer.analyze(
            bundle=bundle,
            evidence=all_evidence,
            anchor_component=bundle.primary_alert().component,
        )
        trace.append(
            InvestigationTraceStep(
                iteration=iteration,
                stage="dependency_tracing",
                action=(
                    f"Traced graph: first_affected={dep_analysis.first_affected_component}, "
                    f"affected={len(dep_analysis.affected_components)}"
                    + (f", cycles_detected={len(dep_analysis.cycles_detected)}" if dep_analysis.has_cycle else "")
                ),
                tool_name="dependency_tracer",
                reason="Identify upstream root component and downstream blast radius without infinite loops",
                new_evidence_count=0,
                evidence_ids=[],
                hypothesis_changed=False,
                timestamp=utc_now_iso(),
            )
        )

        # Step 3: Reconstruct chronological timeline strictly from valid timestamps
        timeline, untimestamped_ids = timeline_builder.build(all_evidence)
        trace.append(
            InvestigationTraceStep(
                iteration=iteration,
                stage="timeline_reconstruction",
                action=(
                    f"Built timeline with {len(timeline)} timestamped event(s); "
                    f"preserved {len(untimestamped_ids)} untimestamped record(s)"
                ),
                tool_name="timeline_builder",
                reason="Establish causal ordering without fabricating missing timestamps",
                new_evidence_count=0,
                evidence_ids=untimestamped_ids[:5],
                hypothesis_changed=False,
                timestamp=utc_now_iso(),
            )
        )

        # Step 4: Generate & evaluate hypotheses and detect contradictions
        hypotheses, contradictions = hypothesis_engine.generate_and_evaluate(
            bundle=bundle,
            playbook=playbook,
            evidence=all_evidence,
            first_affected_component=dep_analysis.first_affected_component,
        )

        hyp_changed = any(
            prev_hyp_statuses.get(h.description) != h.status
            for h in hypotheses
        ) if existing_result else bool(hypotheses)

        trace.append(
            InvestigationTraceStep(
                iteration=iteration,
                stage="hypothesis_evaluation",
                action=self._summarize_hypotheses(hypotheses, len(contradictions)),
                tool_name="hypothesis_engine",
                reason=f"Evaluate playbook '{playbook.id}' hypotheses and cross-source contradictions",
                new_evidence_count=0,
                evidence_ids=[eid for h in hypotheses for eid in h.evidence_ids][:10],
                hypothesis_changed=hyp_changed,
                timestamp=utc_now_iso(),
            )
        )

        total_dupes = (existing_result.duplicate_evidence_skipped if existing_result else 0) + col.duplicate_skipped
        total_injections = (existing_result.prompt_injections_flagged if existing_result else 0) + col.prompt_injections_flagged
        total_masked = (existing_result.secrets_masked_count if existing_result else 0) + col.secrets_masked_count

        result = InvestigationResult(
            hypotheses=hypotheses,
            timeline=timeline,
            untimestamped_evidence_ids=untimestamped_ids,
            affected_components=dep_analysis.affected_components,
            evidence=all_evidence,
            dependency_analysis=dep_analysis,
            contradictions=contradictions,
            duplicate_evidence_skipped=total_dupes,
            prompt_injections_flagged=total_injections,
            secrets_masked_count=total_masked,
            playbook_used=playbook.id,
            missing_sources=col.missing_sources,
            trace=trace,
        )
        return result, list(dict.fromkeys(tools_called))

    @staticmethod
    def _summarize_hypotheses(hypotheses: list[HypothesisRecord], contra_count: int) -> str:
        supported = sum(1 for h in hypotheses if h.status == "supported")
        inconclusive = sum(1 for h in hypotheses if h.status == "inconclusive")
        unverified = sum(1 for h in hypotheses if h.status == "unverified")
        rejected = sum(1 for h in hypotheses if h.status == "rejected")
        return (
            f"Evaluated {len(hypotheses)} hypotheses: {supported} supported, {inconclusive} inconclusive, "
            f"{unverified} unverified, {rejected} rejected; {contra_count} contradiction(s)"
        )


investigation_agent = InvestigationAgent()
