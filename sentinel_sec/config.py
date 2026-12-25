"""Configuration and air-gap enforcement for cassiusstudio/sentinel-sec."""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlparse

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
RAW_DATA_DIR = DATA_DIR / "raw"
PROCESSED_DATA_DIR = DATA_DIR / "processed"
INDEX_DIR = DATA_DIR / "index"
KB_DB_PATH = INDEX_DIR / "sentinel_kb.db"

DEFAULT_OLLAMA_HOST = "http://127.0.0.1:11434"
MODEL_NAME = "cassiusstudio/sentinel-sec"
EMBED_MODEL = "nomic-embed-text:latest"

ALLOWED_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def get_airgapped_ollama_host() -> str:
    """Return Ollama host URL, refusing any non-loopback host to guarantee air-gap."""
    raw = os.environ.get("OLLAMA_HOST", DEFAULT_OLLAMA_HOST).strip()
    if not raw.startswith(("http://", "https://")):
        raw = f"http://{raw}"
    parsed = urlparse(raw)
    hostname = (parsed.hostname or "").lower()
    if hostname not in ALLOWED_LOCAL_HOSTS:
        raise RuntimeError(
            f"Air-gap violation blocked: OLLAMA_HOST='{raw}' is not a loopback address "
            f"({', '.join(sorted(ALLOWED_LOCAL_HOSTS))}). Codebases must never leave localhost."
        )
    return raw.rstrip("/")
