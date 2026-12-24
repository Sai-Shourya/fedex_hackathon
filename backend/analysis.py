"""Group alerts, classify the failure and assess severity."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any

from backend.config import load_yaml_config, minutes_between
from backend.investigation.playbook_manager import PlaybookManager, playbook_manager
from backend.schemas import (
    AlertGroup,
    AlertInfo,
    DependencyAnalysis,
    EvidenceRecord,
    IncidentBundle,
)
from backend.security import input_sanitizer, secret_masker


class AlertCorrelator:
    """Correlates alerts using dependency reachability, shared components, and time proximity."""

    def __init__(self, time_window_minutes: float = 30.0) -> None:
        self.time_window_minutes = time_window_minutes

    def group_alerts(self, bundle: IncidentBundle) -> tuple[list[AlertGroup], bool]:
        alerts = bundle.all_alerts()
        # Build undirected adjacency map from declared dependencies
        undirected: dict[str, set[str]] = {}
        for edge in bundle.dependencies:
            undirected.setdefault(edge.source, set()).add(edge.target)
            undirected.setdefault(edge.target, set()).add(edge.source)

        def connected(comp_a: str, comp_b: str) -> bool:
            if comp_a == comp_b:
                return True
            if comp_a not in undirected or comp_b not in undirected:
                return False
            visited = {comp_a}
            q: deque[str] = deque([comp_a])
            while q:
                cur = q.popleft()
                if cur == comp_b:
                    return True
                for nxt in undirected.get(cur, set()):
                    if nxt not in visited:
                        visited.add(nxt)
                        q.append(nxt)
            return False

        def are_related(a: AlertInfo, b: AlertInfo) -> tuple[bool, str]:
            # Alerts must be close in time and share a service or dependency.
            minutes = minutes_between(a.timestamp, b.timestamp)
            if minutes is not None and minutes > self.time_window_minutes:
                return False, "Outside correlation window"
            if a.component == b.component:
                return True, f"Same component '{a.component}' within correlation window"
            if connected(a.component, b.component):
                return True, f"Connected components ('{a.component}' and '{b.component}') within correlation window"
            return False, "Unrelated components"

        # Connected-components clustering across alerts
        n = len(alerts)
        visited = [False] * n
        clusters: list[tuple[list[AlertInfo], list[str]]] = []

        for i in range(n):
            if visited[i]:
                continue
            visited[i] = True
            cluster = [alerts[i]]
            reasons: list[str] = []
            queue: deque[int] = deque([i])
            while queue:
                idx = queue.popleft()
                for j in range(n):
                    if visited[j]:
                        continue
                    related, reason = are_related(alerts[idx], alerts[j])
                    if related:
                        visited[j] = True
                        cluster.append(alerts[j])
                        if reason not in reasons:
                            reasons.append(reason)
                        queue.append(j)
            if not reasons:
                reason = "Single incoming alert" if n == 1 else "Standalone alert ? no correlation evidence with other alerts"
                reasons.append(reason)
            clusters.append((cluster, reasons))

        groups: list[AlertGroup] = []
        # Largest cluster first
        clusters.sort(key=lambda item: len(item[0]), reverse=True)
        for g_idx, (cluster, reasons) in enumerate(clusters, start=1):
            groups.append(
                AlertGroup(
                    group_id=f"GRP-{g_idx:03d}",
                    primary_component=cluster[0].component,
                    alert_count=len(cluster),
                    alert_types=list(dict.fromkeys(a.type for a in cluster)),
                    alert_messages=[a.message for a in cluster],
                    correlation_reason="; ".join(reasons),
                    is_primary_incident_group=(g_idx == 1),
                )
            )

        return groups, len(groups) > 1


alert_correlator = AlertCorrelator()


@dataclass
class ClassificationOutcome:
    failure_class: str
    display_name: str
    confidence: float
    matched_signals: list[str] = field(default_factory=list)
    candidates: list[dict[str, Any]] = field(default_factory=list)
    used_fallback: bool = False


class FailureClassifier:
    """Compare the same evidence with each playbook. Never use the incident ID."""

    def __init__(self, manager: PlaybookManager | None = None) -> None:
        self.manager = manager or playbook_manager
        self.rules = self.manager.scoring or load_yaml_config("failure_classes.yaml")["classification"]

    def _collect_text(self, alerts, evidence):
        """Keep alert text separate because logs can carry more weight."""
        groups = []
        for group in self.rules["evidence_groups"]:
            messages = []
            for item in evidence:
                if "prompt_injection_detected" in item.flags:
                    continue
                if item.source in group["sources"]:
                    messages.append(item.content.lower())
            groups.append((" ".join(messages), group))

        messages = []
        for alert in alerts:
            message = secret_masker.mask_text(alert.message).masked_text
            if input_sanitizer.sanitize(message).prompt_injection_detected:
                message = ""
            messages.append(f"{alert.type} {message}".lower())
        groups.append((" ".join(messages), self.rules["alert_text"]))
        return groups

    def _score(self, playbook, alert_types, groups):
        """Count each keyword once per evidence group, even if logs repeat it."""
        score = 0.0
        matches = []
        for name in playbook.alert_types:
            if name in alert_types:
                if name in self.rules["broad_alerts"]:
                    score += self.rules["broad_alert_points"]
                else:
                    score += self.rules["alert_type_points"]
                matches.append(f"alert_type:{name}")

        for keyword in playbook.keywords:
            kind = "phrase" if len(keyword.split()) > 1 else "word"
            found = False
            for text, points in groups:
                if keyword in text:
                    score += points[kind]
                    found = True
            if found:
                matches.append(keyword)
        return score, matches

    def classify(self, bundle: IncidentBundle, evidence: list[EvidenceRecord]) -> ClassificationOutcome:
        alerts = bundle.all_alerts()
        groups = self._collect_text(alerts, evidence)
        alert_types = {alert.type.lower() for alert in alerts}
        candidates = []
        for playbook in self.manager.known_failure_classes():
            score, matches = self._score(playbook, alert_types, groups)
            if score > 0:
                candidates.append({
                    "failure_class": playbook.id,
                    "display_name": playbook.display_name,
                    "raw_score": round(score, 2),
                    "matched_signals": matches[:self.rules["displayed_signals"]],
                })

        if not candidates:
            fallback = self.manager.get_playbook("unknown_fallback")
            return ClassificationOutcome(fallback.id, fallback.display_name, 0.0, used_fallback=True)

        candidates.sort(key=lambda item: item["raw_score"], reverse=True)
        best = candidates[0]
        score = best["raw_score"]
        for item in candidates:
            item["normalized_score"] = round(item["raw_score"] / max(score, 1.0), 2)

        # Confidence falls when several explanations compete or the evidence is weak.
        leaders = candidates[:self.rules["confidence_candidates"]]
        total = sum(item["raw_score"] for item in leaders)
        share = score / max(total, 1.0)
        strength = min(1.0, score / self.rules["full_strength_score"])
        confidence = min(self.rules["confidence_cap"], round(share * strength, 2))

        weak = score < self.rules["minimum_score"]
        selected = self.manager.get_playbook("unknown_fallback" if weak else best["failure_class"])
        return ClassificationOutcome(
            failure_class=selected.id,
            display_name=selected.display_name,
            confidence=confidence,
            matched_signals=best["matched_signals"],
            candidates=candidates[:self.rules["displayed_candidates"]],
            used_fallback=weak,
        )


failure_classifier = FailureClassifier()


@dataclass
class SeverityOutcome:
    level: str  # critical | high | medium | low
    score: float
    breakdown: dict[str, Any] = field(default_factory=dict)


class SeverityAssessor:
    """Computes severity based on business impact, SLA breach, scope, and downstream blast radius."""

    def __init__(self, rules_filename: str = "severity_rules.yaml") -> None:
        self.rules = load_yaml_config(rules_filename)

    def assess(
        self,
        bundle: IncidentBundle,
        classification_status: str,
        evidence: list[EvidenceRecord],
        dependency: DependencyAnalysis,
    ) -> SeverityOutcome:
        overrides = self.rules.get("status_overrides", {})
        if classification_status in overrides:
            override_level = str(overrides[classification_status])
            return SeverityOutcome(
                level=override_level,
                score=5.0 if classification_status == "false_alarm" else 15.0,
                breakdown={"status_override": f"{classification_status} -> {override_level}"},
            )

        # Each factor contributes points. Keep the explanation alongside the points.
        rules = self.rules
        alerts = bundle.all_alerts()
        environment = (bundle.platform.environment or "production").lower()
        weights = rules["alert_severity_weights"]
        breakdown = {
            "environment": {"value": environment, "points": rules["environment_weights"].get(environment, 10)},
            "alert_severity": {"points": max(weights.get(a.severity.lower(), 4) for a in alerts)},
        }

        messages = " ".join(a.message.lower() for a in alerts)
        missed_deadline = any(word in messages for word in ("sla breach", "sla violated", "missed sla"))
        if bundle.sla_breached or any(a.sla_breached for a in alerts) or missed_deadline:
            breakdown["sla_breach"] = {"breached": True, "points": rules["sla_breach_bonus"]}

        # Use the largest metric breach so repeated alerts do not add extra points.
        ratio = 0
        for item in evidence:
            if item.source == "metrics" and item.metadata.get("breached"):
                ratio = max(ratio, item.metadata.get("breach_ratio") or 0)
        if ratio > 1:
            band = "ratio_gt_1x"
            if ratio >= 3:
                band = "ratio_gte_3x"
            elif ratio >= 2:
                band = "ratio_gte_2x"
            breakdown["metric_breach"] = {"max_ratio": ratio, "points": rules["metric_breach_scoring"][band]}

        count = len(dependency.affected_components)
        band = "eq_1"
        for limit in (2, 3, 5):
            if count >= limit:
                band = f"gte_{limit}"
        breakdown["affected_components"] = {"count": count, "points": rules["affected_components_scoring"][band]}

        impact = rules["downstream_impact_scoring"]
        first = dependency.first_affected_component or bundle.primary_alert().component
        downstream = len(dependency.downstream_dependencies.get(first, []))
        points = min(impact["max_downstream_node_bonus"], downstream * impact["per_downstream_node"])
        breakdown["downstream_nodes"] = {"count": downstream, "points": points}

        hints = [bundle.business_impact_hint or "", messages, bundle.platform.name]
        hints.extend(a.business_impact or "" for a in alerts)
        text = " ".join(hints).lower()
        keywords = [word for word in impact["customer_facing_or_executive_keywords"] if word in text]
        if keywords:
            bonus = impact["business_impact_keyword_bonus"]
            if len(keywords) == 1:
                bonus = round(bonus * 0.6, 1)
            breakdown["business_impact_keywords"] = {"matched": keywords[:5], "points": bonus}

        score = round(min(100.0, sum(item["points"] for item in breakdown.values())), 1)
        for level in ("critical", "high", "medium", "low"):
            if score >= rules["thresholds"][level]:
                return SeverityOutcome(level=level, score=score, breakdown=breakdown)
        raise ValueError("Severity thresholds must cover scores starting at zero.")


severity_assessor = SeverityAssessor()
