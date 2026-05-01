"""
Risk from word, link, and ML scanners.
Overall score is the largest of the three (0-100).
"""

from __future__ import annotations

from ..config import SCORE_LOW_MAX, SCORE_MEDIUM_MAX
from .evidence import AnalysisEvidence
from ..api.dto import AnalysisResult, AnalysisStatus
from .findings import FindingKind


class RiskScorer:
    LOW_MAX = SCORE_LOW_MAX
    MEDIUM_MAX = SCORE_MEDIUM_MAX
    HIGH_MAX = 100
    # Word score: weight_per_token * scale -> 0-100. 3 weight/token = max risk => scale = 100/3 ≈ 33.
    WORD_SCORE_SCALE = 33

    def score(self, evidence: AnalysisEvidence) -> int:
        word_score = self._score_words(evidence)
        link_score = self._score_links(evidence)
        ml_score = self._score_ml(evidence)
        return max(0, min(100, max(word_score, link_score, ml_score)))

    def _score_words(self, evidence: AnalysisEvidence) -> int:
        """
        0-100 from word findings. WordScanner already stores (ratio x scale) in each finding weight, sum and cap.
        """
        word_findings = [f for f in evidence.findings if f.kind == FindingKind.SUSPICIOUS_WORD]
        if not word_findings:
            return 0
        return min(100, sum(f.weight for f in word_findings))

    def _score_links(self, evidence: AnalysisEvidence) -> int:
        """
        0-100 from link findings.

        Uses sum of all link weights (total_link_weight) so every problematic link
        contributes. Add a small bump for multiple links (ratio: more links = more
        concerning). Final score is capped at 100.
        """
        if evidence.link_count <= 0 or evidence.total_link_weight <= 0:
            return 0

        # Base: sum of all link weights (each suspicious link adds to risk).
        base = evidence.total_link_weight
        # Bump for multiple links: more links in one message is worse than one link.
        multi_bump = min(20, max(0, evidence.link_count - 1) * 5)
        return min(100, base + multi_bump)

    def _score_ml(self, evidence: AnalysisEvidence) -> int:
        """
        0-100 from ML classifier findings.

        TextClassifierScanner emits weights 1-10, so we convert the strongest
        ML signal to 0-100 by multiplying by 10 and capping at 100.
        """
        ml_findings = [f for f in evidence.findings if f.kind == FindingKind.SUSPICIOUS_ML]
        if not ml_findings:
            return 0
        best_weight = max(f.weight for f in ml_findings)
        return max(0, min(100, best_weight * 10))

    def score_to_status(self, score: int) -> AnalysisStatus:
        return AnalysisStatus.OK if score <= self.LOW_MAX else AnalysisStatus.WARNING

    def build_explanation(self, evidence: AnalysisEvidence) -> str:
        parts = []

        word_findings = [f for f in evidence.findings if f.kind == FindingKind.SUSPICIOUS_WORD]
        if word_findings:
            words = sorted({f.matched_text for f in word_findings})
            parts.append(f"Suspicious words: {', '.join(words)}.")

        if evidence.link_count:
            parts.append(
                f"Suspicious links: {evidence.link_count} finding(s), combined risk {evidence.total_link_weight}. See details."
            )

        ml_findings = [f for f in evidence.findings if f.kind == FindingKind.SUSPICIOUS_ML]
        if ml_findings:
            parts.append("ML classifier flagged this message as suspicious.")

        if not parts:
            return "No suspicious findings found in the message."
        return " ".join(parts)

    def build_result(self, evidence: AnalysisEvidence) -> AnalysisResult:
        risk_score = self.score(evidence)
        status = self.score_to_status(risk_score)
        explanation = self.build_explanation(evidence)
        details = evidence.to_details()
        if status == AnalysisStatus.OK:
            return AnalysisResult.ok(score=risk_score, explanation=explanation, details=details)
        return AnalysisResult.warning(score=risk_score, explanation=explanation, details=details)
