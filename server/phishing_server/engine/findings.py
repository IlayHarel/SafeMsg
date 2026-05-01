from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ScannerSource(Enum):
    WORD = "words scanner"
    LINK = "links scanner"
    ML = "ml text classifier scanner"


class FindingKind(Enum):
    SUSPICIOUS_WORD = "suspicious word"
    SUSPICIOUS_LINK = "suspicious link"
    SUSPICIOUS_ML = "suspicious ml text classifier"


@dataclass(frozen=True)
class ScanFinding:
    source: ScannerSource
    kind: FindingKind
    matched_text: str # The exact piece of text that triggered the finding
    weight: int # A numeric value that indicates the severity or importance of the finding
    message: str # A human-readable description of the reason for the finding
    
    # Optional extra data from the scanner: e.g. host, final_url (after redirects), redirect_chain. Used for details and scoring.
    metadata: dict[str, Any] | None = None

    def to_detail_line(self) -> str:
        base = f"[{self.source.value}] {self.kind.value}: {self.matched_text}"
        if self.message:
            base = f"{base} - {self.message}"
        if self.metadata:
            parts = [f"{k}={v}" for k, v in sorted(self.metadata.items()) if v is not None]
            if parts:
                return f"{base} ({', '.join(parts)})"
        return base
