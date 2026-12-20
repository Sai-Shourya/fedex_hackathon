"""Timestamp parsing and normalization helpers."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional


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
