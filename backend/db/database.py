"""Database connections and ORM tables."""

from __future__ import annotations

import time
from collections.abc import Generator
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    create_engine,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import Engine
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    mapped_column,
    relationship,
    sessionmaker,
)

from backend.config import get_logger, get_settings


logger = get_logger(__name__)


class Base(DeclarativeBase):
    """Declarative base for ORM models."""


_engine: Optional[Engine] = None
_session_factory: Optional[sessionmaker[Session]] = None
_db_available: bool = False
_db_last_error: Optional[str] = None
_db_last_probe_ts: float = 0.0
_RECONNECT_COOLDOWN_SECONDS: float = 30.0


def configure_database(database_url: Optional[str] = None) -> Engine:
    """Create or reconfigure SQLAlchemy engine (defaults to PostgreSQL URL)."""
    global _engine, _session_factory, _db_available, _db_last_error, _db_last_probe_ts

    settings = get_settings()
    url = database_url or settings.normalized_database_url
    connect_args = {}
    if url.startswith("sqlite"):
        connect_args = {"check_same_thread": False}
    else:
        # Short connect timeout so startup fails fast if Postgres isn't up yet
        connect_args = {"connect_timeout": 2}

    _engine = create_engine(url, pool_pre_ping=True, future=True, connect_args=connect_args)
    _session_factory = sessionmaker(bind=_engine, autocommit=False, autoflush=False, future=True)

    _db_last_probe_ts = time.monotonic()
    try:
        with _engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        _db_available = True
        _db_last_error = None
        logger.info("Connected to database", extra={"extra_fields": {"dialect": _engine.dialect.name}})
    except Exception as exc:  # pragma: no cover - depends on external daemon
        _db_available = False
        _db_last_error = str(exc)
        logger.warning(
            "PostgreSQL database unreachable; API will keep running with in-memory fallback until DB is available.",
            extra={"extra_fields": {"error": str(exc)}},
        )
    return _engine


def init_db(database_url: Optional[str] = None) -> bool:
    """Initialize engine and create tables idempotently."""

    engine = _engine or configure_database(database_url)
    if not _db_available:
        return False
    try:
        Base.metadata.create_all(bind=engine)
        logger.info("Database schema verified/created.")
        return True
    except Exception as exc:  # pragma: no cover
        logger.error("Failed to create database tables", extra={"extra_fields": {"error": str(exc)}})
        return False


def is_db_available() -> bool:
    return _db_available


def get_db_status(force_probe: bool = False) -> dict[str, object]:
    """Return database status without blocking every request when Postgres is offline."""
    global _db_available, _db_last_error, _db_last_probe_ts
    dialect = _engine.dialect.name if _engine is not None else "unconfigured"
    if _engine is None:
        return {
            "connected": False,
            "dialect": dialect,
            "backend": "postgresql",
            "error": _db_last_error or "Engine not initialized",
        }

    now = time.monotonic()
    should_probe = force_probe or _db_available or (now - _db_last_probe_ts >= _RECONNECT_COOLDOWN_SECONDS)
    if should_probe:
        _db_last_probe_ts = now
        try:
            with _engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            _db_available = True
            _db_last_error = None
        except Exception as exc:
            _db_available = False
            _db_last_error = str(exc)

    return {
        "connected": _db_available,
        "dialect": dialect,
        "backend": "postgresql" if dialect == "postgresql" else dialect,
        "error": None if _db_available else _db_last_error,
    }


def get_session() -> Generator[Optional[Session], None, None]:
    """Yield a SQLAlchemy Session when the database is available."""
    if _session_factory is None or not _db_available:
        yield None
        return
    session = _session_factory()
    try:
        yield session
    finally:
        session.close()


def open_session() -> Optional[Session]:
    """Open a standalone session or return None if DB is offline."""
    if _session_factory is None or not _db_available:
        return None
    return _session_factory()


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
