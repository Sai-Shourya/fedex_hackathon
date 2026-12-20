"""Transparent rule-based severity calculator driven by config/severity_rules.yaml."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from backend.schemas.evidence_schema import DependencyAnalysis, EvidenceRecord
from backend.schemas.incident_schema import IncidentBundle
from backend.utils.logger import load_yaml_config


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
