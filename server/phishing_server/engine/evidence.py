"""
Evidence collected from scanning a message, used to compute the phishing risk score.

The analyzer runs scanners (word, link, ML) on the message text and gathers
ScanFinding instances. This module holds the aggregated result: the list of
findings plus simple aggregates that the scorer can use (token count, link counts/weights).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from .findings import ScanFinding, FindingKind


@dataclass
class AnalysisEvidence:
    """
    Aggregated scan results for one message.

    - findings: all ScanFinding instances from all scanners (word, link, ML).
    - link_count / total_link_weight: used by RiskScorer for link scoring.
    """

    findings: list[ScanFinding] = field(default_factory=list)
    link_count: int = 0
    total_link_weight: int = 0

    def add_findings(self, items: list[ScanFinding]) -> None:
        self.findings.extend(items)
        for f in items:
            if f.kind == FindingKind.SUSPICIOUS_LINK:
                self.link_count += 1
                self.total_link_weight += f.weight

    def to_details(self) -> list[str]:
        return [f.to_detail_line() for f in self.findings]
