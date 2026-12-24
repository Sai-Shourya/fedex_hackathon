"""Investigation Agent: playbook-driven multi-source evidence gathering, hypotheses, timeline, and dependencies."""

from __future__ import annotations

from backend.config import utc_now_iso
from backend.investigation.dependency_tracer import dependency_tracer
from backend.investigation.evidence_collector import (
    ALL_EXPECTED_SOURCES,
    evidence_collector,
    timeline_builder,
)
from backend.investigation.hypothesis_engine import hypothesis_engine
from backend.investigation.playbook_manager import playbook_manager
from backend.schemas import (
    DetectionResult,
    HypothesisRecord,
    IncidentBundle,
    InvestigationResult,
    InvestigationTraceStep,
)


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
        previous = existing_result or InvestigationResult()
        trace = previous.trace.copy()
        existing_evidence = previous.evidence
        prev_hyp_statuses = {h.description: h.status for h in previous.hypotheses}

        def record_step(**details):
            step = InvestigationTraceStep(iteration=iteration, timestamp=utc_now_iso(), **details)
            trace.append(step)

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
        collection = evidence_collector.collect(
            bundle=bundle,
            requested_sources=sources_to_fetch,
            existing_evidence=existing_evidence,
            include_local_fixtures=True,
        )
        all_evidence = existing_evidence + collection.evidence

        trace_ev_ids = [ev.evidence_id for ev in (all_evidence if iteration == 1 else collection.evidence)]
        record_step(
            stage="evidence_collection",
            action=(
                f"Queried read-only adapters: {', '.join(collection.tools_called) or 'none'} "
                f"({len(all_evidence)} total records, {len(collection.evidence)} newly added)"
            ),
            tool_name=",".join(collection.tools_called) or None,
            reason=reason,
            new_evidence_count=len(trace_ev_ids),
            evidence_ids=trace_ev_ids,
        )

        # Step 2: Trace upstream/downstream dependencies (cycle-safe)
        dep_analysis = dependency_tracer.analyze(
            bundle=bundle,
            evidence=all_evidence,
            anchor_component=bundle.primary_alert().component,
        )
        record_step(
            stage="dependency_tracing",
            action=(
                f"Traced graph: first_affected={dep_analysis.first_affected_component}, "
                f"affected={len(dep_analysis.affected_components)}"
                + (f", cycles_detected={len(dep_analysis.cycles_detected)}" if dep_analysis.has_cycle else "")
            ),
            tool_name="dependency_tracer",
            reason="Identify upstream root component and downstream blast radius without infinite loops",
        )

        # Step 3: Reconstruct chronological timeline strictly from valid timestamps
        timeline, untimestamped_ids = timeline_builder.build(all_evidence)
        record_step(
            stage="timeline_reconstruction",
            action=(
                f"Built timeline with {len(timeline)} timestamped event(s); "
                f"preserved {len(untimestamped_ids)} untimestamped record(s)"
            ),
            tool_name="timeline_builder",
            reason="Establish causal ordering without fabricating missing timestamps",
            evidence_ids=untimestamped_ids[:5],
        )

        # Step 4: Generate & evaluate hypotheses and detect contradictions
        hypotheses, contradictions = hypothesis_engine.generate_and_evaluate(
            playbook=playbook,
            evidence=all_evidence,
        )

        hyp_changed = any(
            prev_hyp_statuses.get(h.description) != h.status
            for h in hypotheses
        )

        record_step(
            stage="hypothesis_evaluation",
            action=self._summarize_hypotheses(hypotheses, len(contradictions)),
            tool_name="hypothesis_engine",
            reason=f"Evaluate playbook '{playbook.id}' hypotheses and cross-source contradictions",
            evidence_ids=[eid for h in hypotheses for eid in h.evidence_ids][:10],
            hypothesis_changed=hyp_changed,
        )

        result = InvestigationResult(
            hypotheses=hypotheses,
            timeline=timeline,
            untimestamped_evidence_ids=untimestamped_ids,
            affected_components=dep_analysis.affected_components,
            evidence=all_evidence,
            dependency_analysis=dep_analysis,
            contradictions=contradictions,
            duplicate_evidence_skipped=previous.duplicate_evidence_skipped + collection.duplicate_skipped,
            prompt_injections_flagged=previous.prompt_injections_flagged + collection.prompt_injections_flagged,
            secrets_masked_count=previous.secrets_masked_count + collection.secrets_masked_count,
            playbook_used=playbook.id,
            missing_sources=collection.missing_sources,
            trace=trace,
        )
        return result, list(dict.fromkeys(collection.tools_called))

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
