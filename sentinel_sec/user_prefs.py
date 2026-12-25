"""Persistent air-gapped user preferences (default output format, model tier, accessibility)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sentinel_sec.config import DATA_DIR

VALID_FORMATS = ("md", "json", "sarif", "yaml", "csv", "html", "compact")
PREFS_FILE = DATA_DIR / "user_prefs.json"

DEFAULT_PREFS: dict[str, Any] = {
    "default_format": "md",
    "default_fast": False,
    "plain_accessible": False,
}


def load_prefs(path: Path = PREFS_FILE) -> dict[str, Any]:
    prefs = dict(DEFAULT_PREFS)
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                prefs.update(data)
        except Exception:
            pass
    return prefs


def save_prefs(prefs: dict[str, Any], path: Path = PREFS_FILE) -> dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    merged = dict(DEFAULT_PREFS)
    merged.update(prefs)
    if merged["default_format"] not in VALID_FORMATS:
        raise ValueError(f"Invalid format '{merged['default_format']}'. Choose from: {', '.join(VALID_FORMATS)}")
    path.write_text(json.dumps(merged, indent=2), encoding="utf-8")
    return merged


def set_pref(key: str, value: str, path: Path = PREFS_FILE) -> dict[str, Any]:
    prefs = load_prefs(path)
    if key in {"format", "default_format"}:
        val = value.strip().lower()
        if val not in VALID_FORMATS:
            raise ValueError(f"Unsupported format '{val}'. Supported: {', '.join(VALID_FORMATS)}")
        prefs["default_format"] = val
    elif key in {"fast", "default_fast"}:
        prefs["default_fast"] = value.strip().lower() in {"1", "true", "yes", "on"}
    elif key in {"plain", "plain_accessible"}:
        prefs["plain_accessible"] = value.strip().lower() in {"1", "true", "yes", "on"}
    else:
        raise ValueError(f"Unknown preference key '{key}'. Valid keys: format, fast, plain")
    return save_prefs(prefs, path)
