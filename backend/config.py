"""Structured logging and runtime configuration utilities."""

from __future__ import annotations

import json
import logging
import sys
import yaml
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

from pydantic_settings import BaseSettings, SettingsConfigDict


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = PROJECT_ROOT / "config"
DATA_DIR = PROJECT_ROOT / "data"
OUTPUTS_DIR = PROJECT_ROOT / "outputs"
TEST_DATA_DIR = PROJECT_ROOT / "tests" / "test_data"


class Settings(BaseSettings):
    """Environment-backed runtime settings (never stores hardcoded secrets)."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = "development"
    app_host: str = "0.0.0.0"
    app_port: int = 8000
    log_level: str = "INFO"
    cors_origins: str = "http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173"

    # PostgreSQL primary database URL
    database_url: str = "postgresql+psycopg://postgres:postgres@localhost:5432/incident_intelligence"

    # Optional modular LLM integration
    llm_provider: str = "none"  # none | gemini | openai | anthropic
    llm_model: str = ""
    llm_temperature: float = 0.0
    llm_random_seed: int = 42
    gemini_api_key: str = ""
    openai_api_key: str = ""
    anthropic_api_key: str = ""

    # Investigation safeguards
    max_investigation_iterations: int = 3
    max_investigation_seconds: float = 30.0
    prompt_version: str = "r1-v1.0.0"
    enable_local_adapter_fixtures: bool = True

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def normalized_database_url(self) -> str:
        """Normalize postgres:// or postgresql:// URLs to use psycopg v3 driver."""
        url = self.database_url.strip()
        if url.startswith("postgres://"):
            return url.replace("postgres://", "postgresql+psycopg://", 1)
        if url.startswith("postgresql://") and "+psycopg" not in url and "+asyncpg" not in url:
            return url.replace("postgresql://", "postgresql+psycopg://", 1)
        return url


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()


def load_yaml_config(filename: str) -> dict[str, Any]:
    """Load a YAML configuration file from config/."""
    path = CONFIG_DIR / filename
    if not path.exists():
        raise FileNotFoundError(f"Configuration file not found: {path}")
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if not isinstance(data, dict):
        raise ValueError(f"YAML configuration {filename} must be a mapping at root.")
    return data


class JsonLogFormatter(logging.Formatter):
    """Minimal structured JSON log formatter."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if hasattr(record, "extra_fields") and isinstance(record.extra_fields, dict):
            payload.update(record.extra_fields)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def get_logger(name: str) -> logging.Logger:
    """Return a structured logger configured once."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        level_name = get_settings().log_level.upper()
        logger.setLevel(getattr(logging, level_name, logging.INFO))
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(JsonLogFormatter())
        logger.addHandler(handler)
        logger.propagate = False
    return logger


def parse_timestamp(value: Optional[str]) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime.

    Returns None when value is missing, blank, or unparseable (never invents timestamps).
    """
    if not value or not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
            try:
                parsed = datetime.strptime(cleaned, fmt)
                break
            except ValueError:
                continue
        else:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def format_utc_iso(value: Optional[datetime]) -> Optional[str]:
    """Format a datetime as UTC ISO-8601 ending in 'Z'."""
    if value is None:
        return None
    utc_dt = value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_now_iso() -> str:
    """Return current UTC timestamp formatted as ISO-8601."""
    return format_utc_iso(datetime.now(timezone.utc)) or ""


def minutes_between(ts_a: Optional[str], ts_b: Optional[str]) -> Optional[float]:
    """Return absolute minutes between two ISO timestamps, or None if either is invalid."""
    dt_a = parse_timestamp(ts_a)
    dt_b = parse_timestamp(ts_b)
    if dt_a is None or dt_b is None:
        return None
    return abs((dt_b - dt_a).total_seconds()) / 60.0
