"""SQLAlchemy ORM models for PostgreSQL storage (native JSONB on Postgres)."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.db.database import Base

# Uses native PostgreSQL JSONB when connected to Postgres; falls back cleanly to JSON on SQLite (tests)
JsonPayload = JSON().with_variant(JSONB(), "postgresql")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class IncidentRecordORM(Base):
    """Stored incident bundle and summary detection attributes."""

    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    incident_timestamp: Mapped[str | None] = mapped_column(String(64), nullable=True)
    platform_name: Mapped[str] = mapped_column(String(128), nullable=False)
    environment: Mapped[str] = mapped_column(String(64), nullable=False, default="production")
    alert_type: Mapped[str] = mapped_column(String(128), nullable=False)
    alert_component: Mapped[str] = mapped_column(String(128), nullable=False)
    alert_message: Mapped[str] = mapped_column(Text, nullable=False)

    # Detection summary fields for fast dashboard queries
    is_incident: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    classification_status: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    failure_class: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    severity: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    first_affected_component: Mapped[str | None] = mapped_column(String(128), nullable=True)
    business_impact: Mapped[str | None] = mapped_column(Text, nullable=True)
    confidence_score: Mapped[float | None] = mapped_column(Float, nullable=True)

    # Round 2 extension hooks (unused in Round 1)
    remediation_status: Mapped[str] = mapped_column(String(64), default="round_1_diagnosis_only")
    approval_required: Mapped[bool] = mapped_column(Boolean, default=True)

    raw_bundle_json: Mapped[dict] = mapped_column(JsonPayload, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)

    diagnosis: Mapped["DiagnosisRecordORM | None"] = relationship(
        back_populates="incident", uselist=False, cascade="all, delete-orphan"
    )
    evidence_items: Mapped[list["EvidenceRecordORM"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )
    trace_steps: Mapped[list["InvestigationTraceORM"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )


class DiagnosisRecordORM(Base):
    """Full structured Round 1 diagnostic output stored as JSONB in PostgreSQL."""

    __tablename__ = "diagnoses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_fk: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), unique=True)
    incident_id: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    symptom: Mapped[str] = mapped_column(Text, nullable=False)
    immediate_failure: Mapped[str] = mapped_column(Text, nullable=False)
    root_cause: Mapped[str] = mapped_column(Text, nullable=False)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False)
    confidence_level: Mapped[str] = mapped_column(String(32), nullable=False)
    model_name: Mapped[str] = mapped_column(String(128), nullable=False)
    execution_time_seconds: Mapped[float] = mapped_column(Float, default=0.0)
    full_output_json: Mapped[dict] = mapped_column(JsonPayload, nullable=False)
    human_readable_report: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    incident: Mapped[IncidentRecordORM] = relationship(back_populates="diagnosis")


class EvidenceRecordORM(Base):
    """Normalized masked evidence references linked to an incident."""

    __tablename__ = "evidence_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_fk: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    evidence_id: Mapped[str] = mapped_column(String(64), nullable=False)
    source: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    component: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    timestamp: Mapped[str | None] = mapped_column(String(64), nullable=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False, default="")
    relevance: Mapped[float] = mapped_column(Float, default=0.5)
    data_origin: Mapped[str] = mapped_column(String(64), default="incident_bundle")
    tool_name: Mapped[str] = mapped_column(String(128), default="bundle_reader")
    flags: Mapped[list] = mapped_column(JsonPayload, default=list)
    masked_fields: Mapped[list] = mapped_column(JsonPayload, default=list)

    incident: Mapped[IncidentRecordORM] = relationship(back_populates="evidence_items")


class InvestigationTraceORM(Base):
    """Recorded agent investigation loops, tool calls, and reasoning decisions."""

    __tablename__ = "investigation_traces"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_fk: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    iteration: Mapped[int] = mapped_column(Integer, nullable=False)
    stage: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    tool_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    new_evidence_count: Mapped[int] = mapped_column(Integer, default=0)
    evidence_ids: Mapped[list] = mapped_column(JsonPayload, default=list)
    hypothesis_changed: Mapped[bool] = mapped_column(Boolean, default=False)
    timestamp: Mapped[str] = mapped_column(String(64), nullable=False)

    incident: Mapped[IncidentRecordORM] = relationship(back_populates="trace_steps")
