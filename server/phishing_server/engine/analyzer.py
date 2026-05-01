from __future__ import annotations

from typing import List

from ..api.dto import CheckMessageRequest, AnalysisResult
from ..scanners.base import BaseScanner
from ..utils.logger import get_logger
from .evidence import AnalysisEvidence
from .findings import FindingKind
from .message_cache import MessageCache
from .scorer import RiskScorer

logger = get_logger(__name__)


class MessageAnalyzer:
    def __init__(
        self,
        scanners: List[BaseScanner],
        risk_scorer: RiskScorer,
        message_cache: MessageCache | None = None,
    ) -> None:
        self._scanners = list(scanners)
        self._risk_scorer = risk_scorer
        self._message_cache = message_cache

    def analyze(self, request: CheckMessageRequest) -> AnalysisResult:
        if self._message_cache is not None:
            cached = self._message_cache.get(request.text)
            if cached is not None:
                logger.info("Analysis cache hit")
                return cached

        findings = self._collect_findings(request.text)
        evidence = self._build_evidence(findings)
        result = self._risk_scorer.build_result(evidence)
        if self._message_cache is not None:
            self._message_cache.set(request.text, result)
            logger.info("Analysis result stored in cache")
        logger.info(
            "analysis_completed result_status=%s score=%s finding_count=%s",
            result.status.value,
            result.score,
            len(evidence.findings),
        )
        return result

    def _collect_findings(self, text: str):
        all_findings = []
        for scanner in self._scanners:
            all_findings.extend(scanner.scan(text))
        return all_findings

    def _build_evidence(self, findings) -> AnalysisEvidence:
        link_findings = [f for f in findings if f.kind == FindingKind.SUSPICIOUS_LINK]
        link_count = len(link_findings)
        total_link_weight = sum(f.weight for f in link_findings)

        return AnalysisEvidence(
            findings=list(findings),
            link_count=link_count,
            total_link_weight=total_link_weight,
        )
