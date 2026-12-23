"""Discover and read incident samples."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from backend.config import TEST_DATA_DIR


def _sample_paths():
    """Only expose JSON files directly inside real sample directories."""
    root = TEST_DATA_DIR.resolve()
    if not root.is_dir():
        return
    for folder in sorted(root.iterdir()):
        if not folder.is_dir() or folder.resolve() != folder:
            continue
        for path in sorted(folder.iterdir()):
            if path.suffix.lower() == ".json" and path.is_file() and path.resolve() == path:
                yield path

def _read_sample(path: Path) -> dict[str, Any] | None:
    try:
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    return raw if isinstance(raw, dict) else None

def list_sample_fixtures() -> list[dict[str, Any]]:
    items = []
    for path in _sample_paths():
        raw = _read_sample(path)
        metadata = raw or {}
        items.append({
            "category": path.parent.name,
            "filename": path.name,
            "test_case_id": str(metadata.get("test_case_id") or path.stem),
            "test_case_name": str(metadata.get("test_case_name") or path.stem),
            "description": str(metadata.get("description") or ""),
            "is_malformed_test": raw is None or bool(metadata.get("is_malformed_test")),
        })
    return items


def get_sample_fixture(category: str, filename: str) -> dict[str, Any] | None:
    for path in _sample_paths():
        if (path.parent.name, path.name) == (category, filename):
            return _read_sample(path)
    return None
