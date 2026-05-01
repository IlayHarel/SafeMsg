"""
Simple app configuration constants.
Includes score thresholds, CORS policy, and message-cache settings.
"""

import os
from pathlib import Path

# Score band thresholds (0-100): green / orange / red in API responses; also OK vs WARNING status (≤ LOW_MAX = OK).
# Used in api/dto.py for ResultColor and in RiskScorer.score_to_status().
SCORE_LOW_MAX = 30
SCORE_MEDIUM_MAX = 70

# Fixed paths (independent of current working directory)
PROJECT_ROOT = Path(__file__).resolve().parents[2]
RUNTIME_FILES_DIR = PROJECT_ROOT / "server" / "safemsg_data"

# Dev-only default if MESSAGE_CACHE_DB_PASSWORD is unset. Set the env var in production.
DEFAULT_MESSAGE_CACHE_DB_PASSWORD = "safemsg-local-dev-cache-key"


def cors_origins() -> str:
    # Allow all origins so the client works from any device/IP during local dev.
    return "*"

def message_cache_max_entries() -> int:
    """Maximum number of cached message results."""
    return 2000


def log_file_path() -> str:
    """Log file path under the shared runtime directory."""
    return str(RUNTIME_FILES_DIR / "phishing_server.log")


def message_cache_db_path() -> str:
    """SQLite path for message cache under the shared runtime directory."""
    return str(RUNTIME_FILES_DIR / "message_cache.sqlite")


def message_cache_db_password() -> str:
    """
    Secret for the message cache DB (always SQLCipher-encrypted).
    Override with env MESSAGE_CACHE_DB_PASSWORD; otherwise DEFAULT_MESSAGE_CACHE_DB_PASSWORD is used.
    """
    raw = os.environ.get("MESSAGE_CACHE_DB_PASSWORD", "").strip()
    return raw or DEFAULT_MESSAGE_CACHE_DB_PASSWORD
