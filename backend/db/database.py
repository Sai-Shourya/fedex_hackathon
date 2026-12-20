"""SQLAlchemy 2.x database engine and session management for PostgreSQL."""

from __future__ import annotations

import time
from collections.abc import Generator
from typing import Optional

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from backend.utils.logger import get_logger, get_settings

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
    from backend.db import models  # noqa: F401  ensure ORM metadata is registered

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
