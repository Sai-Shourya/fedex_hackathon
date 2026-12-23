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
        if len(alerts) <= 1:
            primary = alerts[0]
            return (
                [
                    AlertGroup(
                        group_id="GRP-001",
                        primary_component=primary.component,
                        alert_count=1,
                        alert_types=[primary.type],
                        alert_messages=[primary.message],
                        correlation_reason="Single incoming alert",
                        is_primary_incident_group=True,
                    )
                ],
                False,
            )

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
            # Time check when both timestamps exist
            diff_min = minutes_between(a.timestamp, b.timestamp)
            time_far = diff_min is not None and diff_min > self.time_window_minutes

            if a.component == b.component and not time_far:
                return True, f"Same component '{a.component}' within correlation window"
            if connected(a.component, b.component) and not time_far:
                return True, f"Connected components ('{a.component}' and '{b.component}') within correlation window"
            # Shared distinctive error tokens inside same time window (only when not separated by long time)
            if not time_far and a.type == b.type and a.component.split("_")[0] == b.component.split("_")[0] and a.component != b.component:
                # Avoid merging unrelated subsystems that happen to share generic prefixes without graph link
                if len(a.component.split("_")[0]) > 4 and connected(a.component, b.component):
                    return True, "Related subsystem alerts within window"
            return False, "Unrelated components or outside correlation time window"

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
            clusters.append((cluster, reasons or ["Standalone alert — no correlation evidence with other alerts"]))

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

        breakdown: dict[str, Any] = {}
        score = 0.0

        # 1. Environment factor
        env = (bundle.platform.environment or "production").lower()
        env_pts = float(self.rules.get("environment_weights", {}).get(env, 10))
        score += env_pts
        breakdown["environment"] = {"value": env, "points": env_pts}

        # 2. Highest reported alert severity
        sev_weights = self.rules.get("alert_severity_weights", {})
        max_alert_pts = max((float(sev_weights.get(a.severity.lower(), 4)) for a in bundle.all_alerts()), default=4.0)
        score += max_alert_pts
        breakdown["alert_severity"] = {"points": max_alert_pts}

        # 3. SLA breach factor
        sla_breached = bundle.sla_breached or any(bool(a.sla_breached) for a in bundle.all_alerts())
        if not sla_breached:
            alert_text = " ".join(a.message.lower() for a in bundle.all_alerts())
            if "sla breach" in alert_text or "sla violated" in alert_text or "missed sla" in alert_text:
                sla_breached = True
        if sla_breached:
            bonus = float(self.rules.get("sla_breach_bonus", 22))
            score += bonus
            breakdown["sla_breach"] = {"breached": True, "points": bonus}

        # 4. Metric breach magnitude
        max_ratio = 0.0
        for ev in evidence:
            if ev.source == "metrics" and ev.metadata.get("breached"):
                ratio = ev.metadata.get("breach_ratio")
                if isinstance(ratio, (int, float)) and ratio > max_ratio:
                    max_ratio = float(ratio)
        metric_rules = self.rules.get("metric_breach_scoring", {})
        metric_pts = 0.0
        if max_ratio >= 3.0:
            metric_pts = float(metric_rules.get("ratio_gte_3x", 18))
        elif max_ratio >= 2.0:
            metric_pts = float(metric_rules.get("ratio_gte_2x", 12))
        elif max_ratio > 1.0:
            metric_pts = float(metric_rules.get("ratio_gt_1x", 7))
        if metric_pts > 0:
            score += metric_pts
            breakdown["metric_breach"] = {"max_ratio": max_ratio, "points": metric_pts}

        # 5. Affected components scope
        aff_count = len(dependency.affected_components)
        aff_rules = self.rules.get("affected_components_scoring", {})
        if aff_count >= 5:
            aff_pts = float(aff_rules.get("gte_5", 18))
        elif aff_count >= 3:
            aff_pts = float(aff_rules.get("gte_3", 12))
        elif aff_count >= 2:
            aff_pts = float(aff_rules.get("gte_2", 7))
        else:
            aff_pts = float(aff_rules.get("eq_1", 3))
        score += aff_pts
        breakdown["affected_components"] = {"count": aff_count, "points": aff_pts}

        # 6. Downstream impact & business keywords
        ds_rules = self.rules.get("downstream_impact_scoring", {})
        first_comp = dependency.first_affected_component or bundle.primary_alert().component
        downstream_count = len(dependency.downstream_dependencies.get(first_comp, []))
        ds_pts = min(
            float(ds_rules.get("max_downstream_node_bonus", 16)),
            downstream_count * float(ds_rules.get("per_downstream_node", 4)),
        )
        score += ds_pts
        breakdown["downstream_nodes"] = {"count": downstream_count, "points": ds_pts}

        combined_impact_text = " ".join(
            [
                bundle.business_impact_hint or "",
                " ".join(a.business_impact or "" for a in bundle.all_alerts()),
                " ".join(a.message for a in bundle.all_alerts()),
                bundle.platform.name,
            ]
        ).lower()
        kw_list = ds_rules.get("customer_facing_or_executive_keywords", [])
        matched_biz_kws = [kw for kw in kw_list if kw in combined_impact_text]
        if matched_biz_kws:
            biz_pts = float(ds_rules.get("business_impact_keyword_bonus", 15))
            # Scale gracefully if only generic shipment keyword appears
            effective_pts = biz_pts if len(matched_biz_kws) >= 2 else round(biz_pts * 0.6, 1)
            score += effective_pts
            breakdown["business_impact_keywords"] = {"matched": matched_biz_kws[:5], "points": effective_pts}

        capped = round(min(100.0, score), 1)
        thresholds = self.rules.get("thresholds", {"critical": 75, "high": 55, "medium": 30})
        if capped >= float(thresholds.get("critical", 75)):
            level = "critical"
        elif capped >= float(thresholds.get("high", 55)):
            level = "high"
        elif capped >= float(thresholds.get("medium", 30)):
            level = "medium"
        else:
            level = "low"

        return SeverityOutcome(level=level, score=capped, breakdown=breakdown)


severity_assessor = SeverityAssessor()
