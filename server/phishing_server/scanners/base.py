"""
Base type for all scanners. Each scanner takes message text and returns a list of ScanFinding.
The analyzer runs them and passes findings to the scorer.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List
from ..engine.findings import ScanFinding


class BaseScanner(ABC):
    """Implement scan(text) to return findings for a message. Used by MessageAnalyzer."""

    @abstractmethod
    def scan(self, text: str) -> List[ScanFinding]:
        raise NotImplementedError
