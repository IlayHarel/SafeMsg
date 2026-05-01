"""
LogManager: file-based logging for server operations, debugging, and tracking.

Writes errors, requests, and warnings to a text file by level (INFO, WARNING, ERROR).
Do not pass personally identifiable information (PII) to log_event: no message text,
client_id, full URLs, or other user data. Log only request_id, route, status codes,
counts, and error types.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

from ..config import log_file_path

_DEFAULT_LOG_FILE = log_file_path()
_LOG_LEVELS = (logging.INFO, logging.WARNING, logging.ERROR)
_LOGGER_NAME = "phishing_server"


def _ensure_log_dir(log_path: Path) -> None:
    """Create parent directory of log file if it does not exist."""
    parent = log_path.parent
    if parent != log_path and not parent.exists():
        parent.mkdir(parents=True, exist_ok=True)


class LogManager:
    """
    Manages file logging for the server. Use log_event(level, message) to record events.
    Never include personally identifiable information in messages (no message content, client_id, or full URLs).
    """

    def __init__(self, log_file: Optional[str] = None) -> None:
        self._log_file = log_file or _DEFAULT_LOG_FILE
        self._logger: Optional[logging.Logger] = None

    def _get_logger(self) -> logging.Logger:
        if self._logger is not None:
            return self._logger
        self._logger = logging.getLogger(_LOGGER_NAME)
        self._logger.setLevel(logging.INFO)
        # Avoid adding duplicate handlers when get_logger is called multiple times
        if not any(isinstance(h, logging.FileHandler) for h in self._logger.handlers):
            path = Path(self._log_file)
            _ensure_log_dir(path)
            handler = logging.FileHandler(path, encoding="utf-8")
            handler.setLevel(logging.INFO)
            handler.setFormatter(
                logging.Formatter("%(asctime)s %(levelname)s %(name)s - %(message)s")
            )
            self._logger.addHandler(handler)
        return self._logger

    def log_event(self, level: int, message: str, **kwargs: object) -> None:
        """
        Log an event at the given level. Use logging.INFO, logging.WARNING, or logging.ERROR.
        Do not include personally identifiable information (message content, client_id, full URLs)
        in message or kwargs.
        """
        if level not in _LOG_LEVELS:
            level = logging.INFO
        logger = self._get_logger()
        if kwargs:
            # Optional extra context. Must not contain personally identifiable information
            msg = f"{message} | {kwargs}"
        else:
            msg = message
        logger.log(level, msg)

    def save_to_file(self) -> None:
        """Flush any buffered log output to the log file."""
        if self._logger is None:
            return
        for h in self._logger.handlers:
            h.flush()


# Module-level LogManager instance that is configured on first get_logger() with file path from config
_manager: Optional[LogManager] = None


def get_logger(name: str = _LOGGER_NAME) -> logging.Logger:
    """
    Return a logger for the given name (default: phishing_server). The logger writes
    to the shared runtime log file. Use for consistent
    file logging across the server. Do not log PII.
    """
    global _manager
    if _manager is None:
        _manager = LogManager()
    return _manager._get_logger()


def log_event(level: int, message: str, **kwargs: object) -> None:
    """Convenience: log with the shared LogManager."""
    global _manager
    if _manager is None:
        _manager = LogManager()
    _manager.log_event(level, message, **kwargs)
