"""Repository abstraction storing incidents, evidence, traces, and diagnoses.

Uses PostgreSQL via SQLAlchemy when connected. When PostgreSQL is offline in a local
dev environment without Docker/service running, transparently retains data in an
in-memory store flagged as `storage_mode: "in_memory_fallback"` so demos & tests stay
operational while clearly reporting PostgreSQL status in `/api/health`.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Optional

from sqlalchemy import delete, select

from backend.db.database import get_db_status, is_db_available, open_session
from backend.db.models import (
    DiagnosisRecordORM,
    EvidenceRecordORM,
    IncidentRecordORM,
    InvestigationTraceORM,
)
from backend.schemas.diagnosis_schema import DiagnosisOutput
from backend.schemas.incident_schema import IncidentBundle
from backend.utils.logger import get_logger
from backend.utils.time_utils import utc_now_iso

logger = get_logger(__name__)


class IncidentRepository:
    """Unified persistence repository for Round 1 incident intelligence."""

    def __init__(self) -> None:
        # In-memory fallback store used ONLY when PostgreSQL daemon is unavailable
        self._mem_bundles: dict[str, dict[str, Any]] = {}
        self._mem_diagnoses: dict[str, dict[str, Any]] = {}
        self._mem_created_at: dict[str, str] = {}

    def storage_mode(self) -> str:
        if is_db_available():
            status = get_db_status()
            return str(status.get("backend", "postgresql"))
        return "in_memory_fallback"

    def save_incident_bundle(self, bundle: IncidentBundle) -> dict[str, Any]:
        primary = bundle.primary_alert()
        payload = bundle.model_dump(mode="json")
        now = utc_now_iso()

        session = open_session()
        if session is not None:
            try:
                existing = session.execute(
                    select(IncidentRecordORM).where(IncidentRecordORM.incident_id == bundle.incident_id)
                ).scalar_one_or_none()
                if existing is None:
                    existing = IncidentRecordORM(
                        incident_id=bundle.incident_id,
                        incident_timestamp=bundle.timestamp,
                        platform_name=bundle.platform.name,
                        environment=bundle.platform.environment,
                        alert_type=primary.type,
                        alert_component=primary.component,
                        alert_message=primary.message,
                        raw_bundle_json=payload,
                    )
                    session.add(existing)
                else:
                    existing.incident_timestamp = bundle.timestamp
                    existing.platform_name = bundle.platform.name
                    existing.environment = bundle.platform.environment
                    existing.alert_type = primary.type
                    existing.alert_component = primary.component
                    existing.alert_message = primary.message
                    existing.raw_bundle_json = payload
                session.commit()
                return self._orm_summary(existing)
            except Exception as exc:
                session.rollback()
                logger.warning("DB write failed, using memory fallback", extra={"extra_fields": {"error": str(exc)}})
            finally:
                session.close()

        self._mem_bundles[bundle.incident_id] = payload
        self._mem_created_at.setdefault(bundle.incident_id, now)
        return self._mem_summary(bundle.incident_id)

    def save_diagnosis(self, bundle: IncidentBundle, output: DiagnosisOutput) -> dict[str, Any]:
        bundle_dict = bundle.model_dump(mode="json")
        output_dict = output.model_dump(mode="json")
        primary = bundle.primary_alert()
        now = utc_now_iso()

        session = open_session()
        if session is not None:
            try:
                inc = session.execute(
                    select(IncidentRecordORM).where(IncidentRecordORM.incident_id == output.incident_id)
                ).scalar_one_or_none()
                if inc is None:
                    inc = IncidentRecordORM(
                        incident_id=output.incident_id,
                        incident_timestamp=bundle.timestamp,
                        platform_name=bundle.platform.name,
                        environment=bundle.platform.environment,
                        alert_type=primary.type,
                        alert_component=primary.component,
                        alert_message=primary.message,
                        raw_bundle_json=bundle_dict,
                    )
                    session.add(inc)
                    session.flush()

                inc.is_incident = output.detection.is_incident
                inc.classification_status = output.detection.classification_status
                inc.failure_class = output.detection.failure_class
                inc.severity = output.detection.severity
                inc.first_affected_component = output.detection.first_affected_component
                inc.business_impact = output.detection.business_impact
                inc.confidence_score = output.diagnosis.confidence.score
                inc.raw_bundle_json = bundle_dict

                # Replace previous diagnosis, evidence, and trace for idempotent re-investigation
                session.execute(delete(DiagnosisRecordORM).where(DiagnosisRecordORM.incident_fk == inc.id))
                session.execute(delete(EvidenceRecordORM).where(EvidenceRecordORM.incident_fk == inc.id))
                session.execute(delete(InvestigationTraceORM).where(InvestigationTraceORM.incident_fk == inc.id))

                diag_row = DiagnosisRecordORM(
                    incident_fk=inc.id,
                    incident_id=output.incident_id,
                    symptom=output.diagnosis.symptom,
                    immediate_failure=output.diagnosis.immediate_failure,
                    root_cause=output.diagnosis.root_cause,
                    confidence_score=output.diagnosis.confidence.score,
                    confidence_level=output.diagnosis.confidence.level,
                    model_name=output.execution_metadata.model_name,
                    execution_time_seconds=output.execution_metadata.execution_time_seconds,
                    full_output_json=output_dict,
                    human_readable_report=output.human_readable_report,
                )
                session.add(diag_row)

                for ev in output.investigation.evidence:
                    session.add(
                        EvidenceRecordORM(
                            incident_fk=inc.id,
                            evidence_id=ev.evidence_id,
                            source=ev.source,
                            component=ev.component,
                            timestamp=ev.timestamp,
                            description=ev.description,
                            content=ev.content,
                            relevance=ev.relevance,
                            data_origin=ev.data_origin,
                            tool_name=ev.tool_name,
                            flags=ev.flags,
                            masked_fields=ev.masked_fields,
                        )
                    )

                for step in output.investigation.trace:
                    session.add(
                        InvestigationTraceORM(
                            incident_fk=inc.id,
                            iteration=step.iteration,
                            stage=step.stage,
                            action=step.action,
                            tool_name=step.tool_name,
                            reason=step.reason,
                            new_evidence_count=step.new_evidence_count,
                            evidence_ids=step.evidence_ids,
                            hypothesis_changed=step.hypothesis_changed,
                            timestamp=step.timestamp,
                        )
                    )

                session.commit()
                return output_dict
            except Exception as exc:
                session.rollback()
                logger.warning("DB diagnosis save failed; falling back to memory", extra={"extra_fields": {"error": str(exc)}})
            finally:
                session.close()

        self._mem_bundles[output.incident_id] = bundle_dict
        self._mem_diagnoses[output.incident_id] = output_dict
        self._mem_created_at.setdefault(output.incident_id, now)
        return output_dict

    def get_bundle(self, incident_id: str) -> Optional[dict[str, Any]]:
        session = open_session()
        if session is not None:
            try:
                inc = session.execute(
                    select(IncidentRecordORM).where(IncidentRecordORM.incident_id == incident_id)
                ).scalar_one_or_none()
                if inc is not None:
                    return inc.raw_bundle_json
            finally:
                session.close()
        return self._mem_bundles.get(incident_id)

    def get_diagnosis(self, incident_id: str) -> Optional[dict[str, Any]]:
        session = open_session()
        if session is not None:
            try:
                diag = session.execute(
                    select(DiagnosisRecordORM).where(DiagnosisRecordORM.incident_id == incident_id)
                ).scalar_one_or_none()
                if diag is not None:
                    return diag.full_output_json
            finally:
                session.close()
        return self._mem_diagnoses.get(incident_id)

    def list_incidents(self) -> list[dict[str, Any]]:
        session = open_session()
        if session is not None:
            try:
                rows = session.execute(
                    select(IncidentRecordORM).order_by(IncidentRecordORM.updated_at.desc())
                ).scalars().all()
                return [self._orm_summary(row) for row in rows]
            finally:
                session.close()

        items = [self._mem_summary(inc_id) for inc_id in self._mem_bundles]
        items.sort(key=lambda x: x.get("created_at") or "", reverse=True)
        return items

    def list_past_incidents_summary(self, exclude_incident_id: Optional[str] = None) -> list[dict[str, Any]]:
        """Read-only lookup of previously diagnosed incidents for similarity context."""
        results: list[dict[str, Any]] = []
        session = open_session()
        if session is not None:
            try:
                rows = session.execute(
                    select(IncidentRecordORM, DiagnosisRecordORM)
                    .join(DiagnosisRecordORM, DiagnosisRecordORM.incident_fk == IncidentRecordORM.id)
                    .order_by(DiagnosisRecordORM.created_at.desc())
                    .limit(50)
                ).all()
                for inc, diag in rows:
                    if inc.incident_id == exclude_incident_id:
                        continue
                    results.append(
                        {
                            "incident_id": inc.incident_id,
                            "component": inc.first_affected_component or inc.alert_component,
                            "failure_class": inc.failure_class,
                            "root_cause": diag.root_cause,
                            "timestamp": inc.incident_timestamp,
                            "data_origin": "database_history",
                        }
                    )
                return results
            finally:
                session.close()

        for inc_id, diag in self._mem_diagnoses.items():
            if inc_id == exclude_incident_id:
                continue
            results.append(
                {
                    "incident_id": inc_id,
                    "component": diag.get("detection", {}).get("first_affected_component"),
                    "failure_class": diag.get("detection", {}).get("failure_class"),
                    "root_cause": diag.get("diagnosis", {}).get("root_cause"),
                    "timestamp": self._mem_bundles.get(inc_id, {}).get("timestamp"),
                    "data_origin": "database_history",
                }
            )
        return results

    def get_dashboard_stats(self) -> dict[str, Any]:
        incidents = self.list_incidents()
        status_counts: Counter[str] = Counter()
        severity_counts: Counter[str] = Counter()
        failure_class_counts: Counter[str] = Counter()

        for item in incidents:
            status = item.get("classification_status") or "pending"
            status_counts[status] += 1
            if item.get("severity"):
                severity_counts[item["severity"]] += 1
            if item.get("failure_class"):
                failure_class_counts[item["failure_class"]] += 1

        return {
            "total_incidents": len(incidents),
            "confirmed_incidents": status_counts.get("confirmed", 0),
            "suspected_incidents": status_counts.get("suspected", 0),
            "false_alarms": status_counts.get("false_alarm", 0),
            "insufficient_information": status_counts.get("insufficient_information", 0),
            "severity_distribution": {
                "critical": severity_counts.get("critical", 0),
                "high": severity_counts.get("high", 0),
                "medium": severity_counts.get("medium", 0),
                "low": severity_counts.get("low", 0),
            },
            "failure_class_distribution": [
                {"failure_class": fc, "count": cnt}
                for fc, cnt in failure_class_counts.most_common()
            ],
            "recent_incidents": incidents[:10],
            "storage_mode": self.storage_mode(),
        }

    def _orm_summary(self, row: IncidentRecordORM) -> dict[str, Any]:
        return {
            "incident_id": row.incident_id,
            "timestamp": row.incident_timestamp,
            "platform_name": row.platform_name,
            "environment": row.environment,
            "alert_type": row.alert_type,
            "alert_component": row.alert_component,
            "alert_message": row.alert_message,
            "is_incident": row.is_incident,
            "classification_status": row.classification_status,
            "failure_class": row.failure_class,
            "severity": row.severity,
            "first_affected_component": row.first_affected_component,
            "business_impact": row.business_impact,
            "confidence_score": row.confidence_score,
            "has_diagnosis": row.diagnosis is not None,
            "remediation_status": row.remediation_status,
            "created_at": row.created_at.isoformat() if row.created_at else None,
        }

    def _mem_summary(self, incident_id: str) -> dict[str, Any]:
        bundle = self._mem_bundles[incident_id]
        diag = self._mem_diagnoses.get(incident_id)
        alert = bundle.get("alert") or (bundle.get("alerts") or [{}])[0]
        detection = diag.get("detection", {}) if diag else {}
        return {
            "incident_id": incident_id,
            "timestamp": bundle.get("timestamp"),
            "platform_name": bundle.get("platform", {}).get("name", "unknown"),
            "environment": bundle.get("platform", {}).get("environment", "production"),
            "alert_type": alert.get("type", "unknown"),
            "alert_component": alert.get("component", "unknown"),
            "alert_message": alert.get("message", ""),
            "is_incident": detection.get("is_incident"),
            "classification_status": detection.get("classification_status"),
            "failure_class": detection.get("failure_class"),
            "severity": detection.get("severity"),
            "first_affected_component": detection.get("first_affected_component"),
            "business_impact": detection.get("business_impact"),
            "confidence_score": diag.get("diagnosis", {}).get("confidence", {}).get("score") if diag else None,
            "has_diagnosis": diag is not None,
            "remediation_status": "round_1_diagnosis_only",
            "created_at": self._mem_created_at.get(incident_id),
        }


incident_repository = IncidentRepository()
