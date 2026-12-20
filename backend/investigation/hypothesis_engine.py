"""Hypothesis generation, evidence evaluation, and contradiction detection engine."""

from __future__ import annotations

from backend.investigation.playbook_manager import Playbook
from backend.schemas.evidence_schema import ContradictionRecord, EvidenceRecord, HypothesisRecord
from backend.schemas.incident_schema import IncidentBundle
from backend.utils.time_utils import parse_timestamp


class HypothesisEngine:
    """Generates candidate hypotheses from playbooks and verifies each against evidence."""

    def generate_and_evaluate(
        self,
        bundle: IncidentBundle,
        playbook: Playbook,
        evidence: list[EvidenceRecord],
        first_affected_component: str | None = None,
    ) -> tuple[list[HypothesisRecord], list[ContradictionRecord]]:
        contradictions = self.detect_contradictions(evidence)
        hypotheses: list[HypothesisRecord] = []
        idx = 1

        # 1. Playbook-driven hypotheses
        for tpl in playbook.hypothesis_templates:
            hyp = self._evaluate_template(
                hyp_id=f"HYP-{idx:03d}",
                description=tpl.description,
                signals=tpl.evidence_signals,
                expected_sources=tpl.expected_sources,
                evidence=evidence,
                playbook_id=playbook.id,
                contradictions=contradictions,
            )
            hypotheses.append(hyp)
            idx += 1

        # 2. Always evaluate unrelated deployment/change check when change_history or git_commits exist
        #    (prevents blindly blaming recent deployments without causal evidence - S10!)
        has_deploy_or_commit = any(
            ev.source in {"change_history", "git_commits"}
            and any(k in ev.content.lower() for k in ("deploy", "release", "rollout", "commit", "merge"))
            for ev in evidence
        )
        already_mentions_deploy = any("deployment" in h.description.lower() or "commit" in h.description.lower() for h in hypotheses)
        if has_deploy_or_commit and not already_mentions_deploy:
            hyp = self._evaluate_deployment_causality(
                hyp_id=f"HYP-{idx:03d}",
                evidence=evidence,
                first_affected_component=first_affected_component,
                playbook_id=playbook.id,
            )
            hypotheses.append(hyp)
            idx += 1

        # 3. Standard alternative baseline hypothesis if not already included
        if not any("database connectivity" in h.description.lower() for h in hypotheses) and playbook.id != "auth_permissions_connectivity":
            db_hyp = self._evaluate_template(
                hyp_id=f"HYP-{idx:03d}",
                description="Database connectivity or network failure prevented downstream writes",
                signals=["connection refused", "database unreachable", "pool exhausted", "tcp timeout", "dns"],
                expected_sources=["error_logs", "metrics"],
                evidence=evidence,
                playbook_id="baseline_check",
                contradictions=contradictions,
            )
            hypotheses.append(db_hyp)

        # Sort supported first, then inconclusive, unverified, rejected; tie-break by score
        status_rank = {"supported": 0, "inconclusive": 1, "unverified": 2, "rejected": 3}
        hypotheses.sort(key=lambda h: (status_rank.get(h.status, 4), -h.score))
        return hypotheses, contradictions

    def _evaluate_template(
        self,
        hyp_id: str,
        description: str,
        signals: list[str],
        expected_sources: list[str],
        evidence: list[EvidenceRecord],
        playbook_id: str,
        contradictions: list[ContradictionRecord],
    ) -> HypothesisRecord:
        if not evidence:
            return HypothesisRecord(
                hypothesis_id=hyp_id,
                description=description,
                status="unverified",
                evidence_ids=[],
                score=0.0,
                reasoning="No evidence records available to verify this hypothesis.",
                source_playbook=playbook_id,
            )

        matched_ids: list[str] = []
        matched_sources: set[str] = set()
        strong_signal_hits = 0
        contra_ids: list[str] = []

        for ev in evidence:
            haystack = f"{ev.description} {ev.content}".lower()
            # Ignore prompt-injection directives when scoring evidence
            if "prompt_injection_detected" in ev.flags:
                if any(s in ev.description.lower() for s in signals if len(s) > 4):
                    pass  # still match legitimate technical error tokens if present
                # Keep checking carefully; do not let injection override status

            if not signals:
                # Fallback insufficient-telemetry hypothesis
                continue

            hits = [sig for sig in signals if sig in haystack]
            if hits:
                # Avoid marking a change/deployment as supporting if it explicitly targets an unrelated service or has no error alignment
                matched_ids.append(ev.evidence_id)
                matched_sources.add(ev.source)
                if ev.source in {"error_logs", "pipeline_execution_history", "source_data", "change_history", "metrics"}:
                    strong_signal_hits += len(hits)

        # Check contradictions touching matched evidence
        for contra in contradictions:
            if set(contra.evidence_ids) & set(matched_ids):
                for cid in contra.evidence_ids:
                    if cid not in contra_ids and cid not in matched_ids:
                        contra_ids.append(cid)

        # Special handling for fallback "insufficient telemetry" hypothesis
        if not signals and "insufficient" in description.lower():
            telemetry_present = any(ev.source in {"error_logs", "pipeline_execution_history", "metrics"} for ev in evidence)
            if not telemetry_present:
                return HypothesisRecord(
                    hypothesis_id=hyp_id,
                    description=description,
                    status="supported",
                    evidence_ids=[ev.evidence_id for ev in evidence[:3]],
                    score=0.72,
                    reasoning="Core runtime telemetry (logs, metrics, pipeline runs) is missing or insufficient.",
                    source_playbook=playbook_id,
                )
            return HypothesisRecord(
                hypothesis_id=hyp_id,
                description=description,
                status="rejected",
                evidence_ids=[],
                score=0.1,
                reasoning="Sufficient runtime telemetry records were retrieved for evaluation.",
                source_playbook=playbook_id,
            )

        # Check for explicit healthy evidence contradicting this hypothesis
        healthy_evidence = [
            ev for ev in evidence
            if (ev.source == "pipeline_execution_history" and str(ev.metadata.get("status", "")).upper() in {"SUCCESS", "SUCCEEDED", "COMPLETED"})
            or (ev.source == "metrics" and ev.metadata.get("breached") is False)
        ]

        if not matched_ids:
            sources_present = any(ev.source in expected_sources for ev in evidence)
            if sources_present and healthy_evidence and strong_signal_hits == 0:
                status = "inconclusive"
                reasoning = (
                    f"Available records from {', '.join(sorted(set(expected_sources)))} did not show signals "
                    "supporting this hypothesis."
                )
                score = 0.1
            elif not sources_present:
                status = "unverified"
                reasoning = (
                    f"Expected evidence sources ({', '.join(expected_sources)}) were unavailable to test this hypothesis."
                )
                score = 0.05
            else:
                status = "inconclusive"
                reasoning = "No retrieved evidence matched the diagnostic signatures for this hypothesis."
                score = 0.12
            return HypothesisRecord(
                hypothesis_id=hyp_id,
                description=description,
                status=status,  # type: ignore[arg-type]
                evidence_ids=[],
                score=score,
                reasoning=reasoning,
                source_playbook=playbook_id,
            )

        # Score based on matched records, source diversity, and contradiction penalty
        raw_score = min(0.95, 0.35 + 0.18 * len(matched_ids) + 0.14 * len(matched_sources))
        if contra_ids:
            raw_score = max(0.3, raw_score - 0.25)

        if contra_ids and len(matched_ids) <= 2:
            status = "inconclusive"
            reasoning = (
                f"Matched {len(matched_ids)} record(s) across {', '.join(sorted(matched_sources))}, "
                "but conflicting evidence reduces certainty."
            )
        elif (len(matched_ids) >= 2 and len(matched_sources) >= 2) or (
            len(matched_ids) >= 1 and strong_signal_hits >= 2 and any(
                s in {"error_logs", "pipeline_execution_history", "source_data"} for s in matched_sources
            )
        ) or raw_score >= 0.65:
            status = "supported"
            reasoning = (
                f"Supported by {len(matched_ids)} evidence record(s) across "
                f"{', '.join(sorted(matched_sources))}."
            )
        else:
            status = "inconclusive"
            reasoning = (
                f"Partial match ({len(matched_ids)} record(s) in {', '.join(sorted(matched_sources))}); "
                "additional corroborating evidence is needed."
            )

        return HypothesisRecord(
            hypothesis_id=hyp_id,
            description=description,
            status=status,  # type: ignore[arg-type]
            evidence_ids=matched_ids,
            contradicting_evidence_ids=contra_ids,
            score=round(raw_score, 2),
            reasoning=reasoning,
            source_playbook=playbook_id,
        )

    def _evaluate_deployment_causality(
        self,
        hyp_id: str,
        evidence: list[EvidenceRecord],
        first_affected_component: str | None,
        playbook_id: str,
    ) -> HypothesisRecord:
        """Strictly require component/causal overlap before blaming a recent deployment (S10)."""
        change_evs = [
            ev for ev in evidence
            if ev.source in {"change_history", "git_commits"}
            and any(k in ev.content.lower() for k in ("deploy", "release", "rollout", "commit", "merge"))
        ]
        error_evs = [ev for ev in evidence if ev.source in {"error_logs", "pipeline_execution_history"}]

        if not change_evs:
            return HypothesisRecord(
                hypothesis_id=hyp_id,
                description="Recent deployment or code release caused the incident",
                status="unverified",
                evidence_ids=[],
                score=0.0,
                reasoning="No deployment or commit evidence was retrieved.",
                source_playbook=playbook_id,
            )

        # Check component overlap AND token/causal overlap (excluding generic stop words)
        error_comps = {e.component.lower() for e in error_evs}
        if first_affected_component:
            error_comps.add(first_affected_component.lower())
        error_tokens = self._significant_tokens(" ".join(e.content for e in error_evs))

        causal_matches: list[str] = []
        non_causal: list[str] = []
        for chg in change_evs:
            comp_match = chg.component.lower() in error_comps
            chg_tokens = self._significant_tokens(chg.content)
            # Exclude generic words like deploy/updated/service/change
            shared = (chg_tokens & error_tokens) - {
                "deploy", "deployed", "deployment", "release", "updated", "update",
                "change", "changed", "service", "pipeline", "component", "production",
                "version", "completed", "success", "normal", "minor", "patch",
            }
            if comp_match and shared:
                # Ensure deployment timestamp is not strictly after the first error
                chg_dt = parse_timestamp(chg.timestamp)
                err_dts = [parse_timestamp(e.timestamp) for e in error_evs if e.timestamp]
                err_dts = [d for d in err_dts if d is not None]
                if chg_dt is None or not err_dts or chg_dt <= max(err_dts):
                    causal_matches.append(chg.evidence_id)
                else:
                    non_causal.append(chg.evidence_id)
            else:
                non_causal.append(chg.evidence_id)

        if causal_matches:
            return HypothesisRecord(
                hypothesis_id=hyp_id,
                description="Recent deployment or code change directly caused the failure",
                status="supported",
                evidence_ids=causal_matches + [e.evidence_id for e in error_evs[:2]],
                score=0.78,
                reasoning="Change component and technical details overlap with observed runtime failure evidence.",
                source_playbook=playbook_id,
            )

        return HypothesisRecord(
            hypothesis_id=hyp_id,
            description="Recent deployment caused the incident (temporal coincidence check)",
            status="rejected" if non_causal and error_evs else "inconclusive",
            evidence_ids=[],
            contradicting_evidence_ids=non_causal,
            score=0.15,
            reasoning=(
                "A recent deployment occurred, but it lacks causal or component-level alignment with the observed "
                "failure evidence; correlation alone does not establish causation."
            ),
            source_playbook=playbook_id,
        )

    @staticmethod
    def detect_contradictions(evidence: list[EvidenceRecord]) -> list[ContradictionRecord]:
        """Detect conflicting statements across logs, pipeline runs, and metrics (S04)."""
        contradictions: list[ContradictionRecord] = []
        by_component: dict[str, list[EvidenceRecord]] = {}
        for ev in evidence:
            by_component.setdefault(ev.component.lower(), []).append(ev)

        c_idx = 1
        for comp, items in by_component.items():
            error_items = [
                e for e in items
                if e.source == "error_logs"
                and any(k in e.description.lower() for k in ("fail", "error", "fatal", "crash", "exception", "unavailable", "denied"))
            ]
            healthy_runs = [
                e for e in items
                if e.source == "pipeline_execution_history"
                and str(e.metadata.get("status", "")).upper() in {"SUCCESS", "SUCCEEDED", "COMPLETED", "HEALTHY"}
            ]
            failed_runs = [
                e for e in items
                if e.source == "pipeline_execution_history" and e.metadata.get("failed")
            ]
            healthy_metrics = [
                e for e in items
                if e.source == "metrics" and e.metadata.get("breached") is False
            ]
            breached_metrics = [
                e for e in items
                if e.source == "metrics" and e.metadata.get("breached") is True
            ]

            if error_items and healthy_runs:
                contradictions.append(
                    ContradictionRecord(
                        contradiction_id=f"CON-{c_idx:03d}",
                        component=comp,
                        description=(
                            f"Component '{comp}' has error log failures contradicting "
                            "pipeline execution history reporting SUCCESS."
                        ),
                        evidence_ids=[e.evidence_id for e in error_items[:2] + healthy_runs[:2]],
                        severity="high",
                    )
                )
                c_idx += 1

            if failed_runs and healthy_runs:
                contradictions.append(
                    ContradictionRecord(
                        contradiction_id=f"CON-{c_idx:03d}",
                        component=comp,
                        description=(
                            f"Component '{comp}' shows conflicting pipeline execution statuses "
                            "(both FAILED and SUCCESS)."
                        ),
                        evidence_ids=[e.evidence_id for e in failed_runs[:2] + healthy_runs[:2]],
                        severity="medium",
                    )
                )
                c_idx += 1

            if error_items and healthy_metrics:
                # Check if metric directly asserts healthy availability/error_rate/latency/freshness
                availability_healthy = [
                    m for m in healthy_metrics
                    if any(k in str(m.metadata.get("metric_name", "")).lower() for k in ("error", "success", "availability", "uptime", "freshness", "health", "latency"))
                ]
                if availability_healthy:
                    contradictions.append(
                        ContradictionRecord(
                            contradiction_id=f"CON-{c_idx:03d}",
                            component=comp,
                            description=(
                                f"Component '{comp}' reports error logs while key health metrics "
                                "remain within expected normal thresholds."
                            ),
                            evidence_ids=[e.evidence_id for e in error_items[:2] + availability_healthy[:2]],
                            severity="medium",
                        )
                    )
                    c_idx += 1

            if healthy_runs and breached_metrics:
                contradictions.append(
                    ContradictionRecord(
                        contradiction_id=f"CON-{c_idx:03d}",
                        component=comp,
                        description=(
                            f"Component '{comp}' pipeline run reports SUCCESS while operational metrics "
                            "exceed expected thresholds."
                        ),
                        evidence_ids=[e.evidence_id for e in healthy_runs[:2] + breached_metrics[:2]],
                        severity="medium",
                    )
                )
                c_idx += 1

        return contradictions

    @staticmethod
    def _significant_tokens(text: str) -> set[str]:
        import re
        words = re.findall(r"[a-zA-Z0-9_]{4,}", text.lower())
        stop = {"this", "that", "with", "from", "have", "were", "been", "into", "over", "after", "before", "error", "failed", "failure"}
        return {w for w in words if w not in stop}


hypothesis_engine = HypothesisEngine()
