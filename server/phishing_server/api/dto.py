"""
Data transfer objects (DTOs) for the phishing check API.

Defines request/response objects: CheckMessageRequest (request for POST /check-msg body),
AnalysisResult (response when the server analyzes a message),
and ServerStatusResponse (response for GET /server-status). 
AnalysisStatus is the result status enum.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, ClassVar


class AnalysisStatus(Enum):
    """
    Result status for a message check: OK (low risk), WARNING (medium/high), or ERROR (failure).
    """
    OK = "OK"
    WARNING = "WARNING"
    ERROR = "ERROR"


class ResultColor(str, Enum):
    """
    Display color for the risk score in the client UI.
    Subclassing str makes instances JSON-serializable as plain strings.
    """
    GREEN = "green"
    ORANGE = "orange"
    RED = "red"


@dataclass(frozen=True)
class CheckMessageRequest:
    """
    Incoming request to check a message for phishing. Built from JSON and validated.
    """

    text: str
    timestamp: str
    client_id: str

    MAX_TEXT_LENGTH: ClassVar[int] = 500
    MAX_TIMESTAMP_AGE_SECONDS: ClassVar[int] = 5 * 60  # ±5 min for replay protection

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CheckMessageRequest":
        """
        Build a request from a JSON-like dict. Does not validate so call validate() after.
        """
        if not isinstance(data, dict):
            raise ValueError("Payload must be a JSON object.")
        return cls(
            text=str(data.get("text", "")),
            timestamp=str(data.get("timestamp", "")),
            client_id=str(data.get("client_id", "")),
        )

    def validate(self) -> None:
        """
        Raise ValueError if required fields are missing, text exceeds max length,
        or timestamp is outside the allowed window (replay protection).
        """
        if not self.text or not self.text.strip():
            raise ValueError("Field 'text' is required.")
        if len(self.text) > self.MAX_TEXT_LENGTH:
            raise ValueError(f"Field 'text' exceeds max length {self.MAX_TEXT_LENGTH}.")
        if not self.timestamp or not self.timestamp.strip():
            raise ValueError("Field 'timestamp' is required.")
        if not self.client_id or not self.client_id.strip():
            raise ValueError("Field 'client_id' is required.")

        # Replay protection: timestamp must be within ±MAX_TIMESTAMP_AGE_SECONDS of now (UTC)
        try:
            # Client sends ISO 8601 (e.g. JS Date.toISOString()). We parse with fromisoformat(),
            # which follows the same standard but only accepts +00:00 for UTC, not Z.
            ts_str = self.timestamp.strip().replace("Z", "+00:00")
            ts = datetime.fromisoformat(ts_str)
            # If timestamp had no timezone, treat it as UTC so `ts` and `now` are comparable.
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            delta = abs((ts - now).total_seconds())
            if delta > self.MAX_TIMESTAMP_AGE_SECONDS:
                raise ValueError(
                    f"Request timestamp is too old or in the future (allowed window: ±{self.MAX_TIMESTAMP_AGE_SECONDS}s)."
                )
        except ValueError as e:
            if "timestamp" in str(e).lower() or "allowed window" in str(e):
                raise
            raise ValueError("Field 'timestamp' must be a valid ISO 8601 datetime (e.g. 2025-03-05T12:00:00Z).")

    def to_dict(self) -> dict[str, Any]:
        """
        Serialize to a dict suitable for JSON.
        """
        return {"text": self.text, "timestamp": self.timestamp, "client_id": self.client_id}


from ..config import SCORE_LOW_MAX, SCORE_MEDIUM_MAX


def _score_to_color(score: int, status: AnalysisStatus) -> ResultColor:
    """Return display color: green (low), orange (medium), red (high or error)."""
    if status == AnalysisStatus.ERROR:
        return ResultColor.RED
    if score <= SCORE_LOW_MAX:
        return ResultColor.GREEN
    if score <= SCORE_MEDIUM_MAX:
        return ResultColor.ORANGE
    return ResultColor.RED


@dataclass
class AnalysisResult:
    """
    Result of checking a message: status, 0-100 score, color for UI, explanation, and optional details list.
    """

    status: AnalysisStatus
    score: int
    color: ResultColor
    explanation: str
    details: list[str] = field(default_factory=list)

    @classmethod
    def ok(cls, score: int, explanation: str, details: list[str] | None = None) -> "AnalysisResult":
        """Create a low-risk (OK) result."""
        return cls(
            status=AnalysisStatus.OK,
            score=score,
            color=_score_to_color(score, AnalysisStatus.OK),
            explanation=explanation,
            details=details or [],
        )

    @classmethod
    def warning(cls, score: int, explanation: str, details: list[str] | None = None) -> "AnalysisResult":
        """Create a medium/high-risk (WARNING) result."""
        return cls(
            status=AnalysisStatus.WARNING,
            score=score,
            color=_score_to_color(score, AnalysisStatus.WARNING),
            explanation=explanation,
            details=details or [],
        )

    @classmethod
    def error(cls, explanation: str, details: list[str] | None = None) -> "AnalysisResult":
        """Create an error result (e.g. validation or server failure). Score is 0."""
        return cls(
            status=AnalysisStatus.ERROR,
            score=0,
            color=ResultColor.RED,
            explanation=explanation,
            details=details or [],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "score": int(self.score),
            "color": str(self.color.value),
            "explanation": self.explanation,
            "details": list(self.details),
        }


@dataclass(frozen=True)
class ServerStatusResponse:
    """
    Response for GET /server-status.
    It indicates the server is ready to accept requests.
    """

    status: str = "Server is ready"

    def to_dict(self) -> dict[str, Any]:
        return {"status": self.status}
