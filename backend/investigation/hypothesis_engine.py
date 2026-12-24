"""Compare possible causes with retrieved evidence. Never use the practice answer key."""
import re

from backend.config import parse_timestamp
from backend.investigation.playbook_manager import HypothesisTemplate
from backend.schemas import ContradictionRecord, HypothesisRecord


NETWORK = HypothesisTemplate(
    id_suffix="network",
    description="Database connectivity or network failure prevented downstream writes",
    evidence_signals=["connection refused", "database unreachable", "pool exhausted", "tcp timeout", "dns"],
    expected_sources=["error_logs", "metrics"],
)
RUNTIME = {"error_logs", "pipeline_execution_history", "metrics"}
SUCCESS = {"SUCCESS", "SUCCEEDED", "COMPLETED", "HEALTHY"}


def check_clues(template, evidence, conflicts):
    """Look for the playbook's clues and record which sources agree or disagree."""
    sources = {item.source for item in evidence}
    if not evidence:
        return dict(status="unverified", reasoning="No evidence available.")
    if not template.evidence_signals and "insufficient" in template.description.lower():
        if sources & RUNTIME:
            return dict(status="rejected", score=0.1, reasoning="Runtime records are available.")
        return dict(status="supported", score=0.72, evidence_ids=[e.evidence_id for e in evidence[:3]],
                    reasoning="No error logs, runs or metrics were retrieved.")

    matches = []
    strong_hits = 0
    for item in evidence:
        text = (item.description + " " + item.content).lower()
        hits = [word for word in template.evidence_signals if word in text]
        if hits:
            matches.append(item)
            if item.source in RUNTIME or item.source in {"source_data", "change_history"}:
                strong_hits += len(hits)

    if not matches:
        if not sources.intersection(template.expected_sources):
            return dict(status="unverified", score=0.05, reasoning="Expected sources are unavailable.")
        healthy = any(e.metadata.get("breached") is False or
                      str(e.metadata.get("status")).upper() in SUCCESS for e in evidence)
        return dict(status="inconclusive", score=0.1 if healthy else 0.12,
                    reasoning="No matching clues in the available records.")

    ids = [item.evidence_id for item in matches]
    matched_sources = {item.source for item in matches}
    opposing = []
    for conflict in conflicts:
        if set(ids).intersection(conflict.evidence_ids):
            for key in conflict.evidence_ids:
                if key not in ids and key not in opposing:
                    opposing.append(key)

    # More independent sources strengthen a match. Conflicts reduce the score.
    score = min(0.95, 0.35 + 0.18 * len(ids) + 0.14 * len(matched_sources))
    direct = matched_sources.intersection({"error_logs", "pipeline_execution_history", "source_data"})
    if opposing:
        score = max(0.3, score - 0.25)
    status = "inconclusive"
    if opposing and len(ids) <= 2:
        reason = "Conflicting records prevent a firm conclusion."
    elif score >= 0.65 or len(matched_sources) >= 2 or (direct and strong_hits >= 2):
        status = "supported"
        reason = "Matching clues in " + ", ".join(sorted(matched_sources))
    else:
        reason = "Partial match. Another source is needed."
    return dict(status=status, score=round(score, 2), reasoning=reason,
                evidence_ids=ids, contradicting_evidence_ids=opposing)


def technical_words(text):
    ignored = set("this that with from have were been into over after before error failed failure "
                  "deploy deployed deployment release updated update change changed service pipeline "
                  "component production version completed success normal minor patch".split())
    return set(re.findall(r"[a-z0-9_]{4,}", text.lower())) - ignored


def check_deployment(changes, evidence):
    """A recent change alone cannot explain an outage."""
    errors = [e for e in evidence if e.source == "error_logs" or
              (e.source == "pipeline_execution_history" and e.metadata.get("failed"))]
    for change in changes:
        for error in errors:
            if change.component != error.component:
                continue
            if not technical_words(change.content).intersection(technical_words(error.content)):
                continue
            before = parse_timestamp(change.timestamp)
            after = parse_timestamp(error.timestamp)
            if before and after and before <= after:
                return dict(status="supported", score=0.78, evidence_ids=[change.evidence_id, error.evidence_id],
                            reasoning="The change preceded a matching failure on the same component.")
            if not before or not after:
                return dict(status="inconclusive", score=0.15, evidence_ids=[change.evidence_id, error.evidence_id],
                            reasoning="Missing timestamps prevent establishing event order.")
    return dict(status="rejected" if errors else "inconclusive", score=0.15,
                contradicting_evidence_ids=[c.evidence_id for c in changes],
                reasoning="No earlier change matched the failing component and error details.")


def detect_contradictions(evidence):
    """Compare records only within the same component."""
    groups = {}
    for item in evidence:
        groups.setdefault(item.component, []).append(item)

    conflicts = []
    for component, records in groups.items():
        errors = [e for e in records if e.source == "error_logs"]
        runs = [e for e in records if e.source == "pipeline_execution_history"]
        passed = [e for e in runs if str(e.metadata.get("status")).upper() in SUCCESS]
        failed = [e for e in runs if e.metadata.get("failed")]
        metrics = [e for e in records if e.source == "metrics"]
        breached = [e for e in metrics if e.metadata.get("breached")]
        healthy = []
        for metric in metrics:
            name = str(metric.metadata.get("metric_name", "")).lower()
            indicators = ("error", "success", "availability", "uptime", "freshness", "health", "latency")
            if metric.metadata.get("breached") is False and any(word in name for word in indicators):
                healthy.append(metric)

        comparisons = [
            (errors, passed, "Error logs conflict with a successful run.", "high"),
            (failed, passed, "Both failed and successful runs were recorded.", "medium"),
            (errors, healthy, "Error logs conflict with healthy metrics.", "medium"),
            (passed, breached, "A run succeeded while a metric exceeded its limit.", "medium"),
        ]
        for left, right, message, severity in comparisons:
            if left and right:
                conflicts.append(ContradictionRecord(
                    contradiction_id=f"CON-{len(conflicts)+1:03d}", component=component,
                    description=f"{component}: {message}", severity=severity,
                    evidence_ids=[e.evidence_id for e in left[:2] + right[:2]],
                ))
    return conflicts


class HypothesisEngine:
    def generate_and_evaluate(self, playbook, evidence):
        records = [e for e in evidence if "prompt_injection_detected" not in e.flags]
        conflicts = detect_contradictions(records)
        results = []

        def add(description, outcome, source=playbook.id):
            results.append(HypothesisRecord(
                hypothesis_id=f"HYP-{len(results)+1:03d}", description=description,
                source_playbook=source, **outcome,
            ))

        for template in playbook.hypothesis_templates:
            add(template.description, check_clues(template, records, conflicts))

        descriptions = " ".join(h.description.lower() for h in results)
        changes = []
        for item in records:
            if item.source in {"change_history", "git_commits"}:
                if any(word in item.content.lower() for word in ("deploy", "release", "rollout", "commit", "merge")):
                    changes.append(item)
        if changes and "deployment" not in descriptions and "commit" not in descriptions:
            add("A recent deployment contributed to the failure", check_deployment(changes, records))
        if playbook.id != "auth_permissions_connectivity" and "database connectivity" not in descriptions:
            add(NETWORK.description, check_clues(NETWORK, records, conflicts), "baseline_check")

        order = ["supported", "inconclusive", "unverified", "rejected"]
        results.sort(key=lambda h: (order.index(h.status), -h.score))
        return results, conflicts


hypothesis_engine = HypothesisEngine()
