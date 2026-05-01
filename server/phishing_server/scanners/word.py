"""
Word scanner: finds suspicious words in message text and emits ScanFindings (FindingKind.SUSPICIOUS_WORD).
Per-word weights feed into RiskScorer’s word score.
"""

from __future__ import annotations

from collections import Counter
from typing import Dict, List, Set

from ..engine.findings import ScanFinding, ScannerSource, FindingKind
from ..utils.text import normalize_and_tokenize
from .base import BaseScanner


class WordScanner(BaseScanner):
    # Words we treat as suspicious; value = weight (1-3) for scoring. Only these produce findings.
    DEFAULT_SUSPICIOUS_WORD_WEIGHTS: Dict[str, int] = {
        # High weight (3): credentials, money, urgency
        "password": 3, "סיסמה": 3, "bank": 3, "בנק": 3, "verify": 3, "אימות": 3,
        "account": 3, "חשבון": 3, "suspended": 3, "נחסם": 3, "otp": 3,
        # Medium (2): action / lure
        "urgent": 2, "דחוף": 2, "login": 2, "התחברות": 2, "confirm": 2, "אשר": 2,
        "security": 2, "prize": 2, "פרס": 2, "gift": 2, "מתנה": 2,
        # Lower (1): generic
        "click": 1, "לחץ": 1, "link": 1, "קישור": 1,
    }
    # Must match RiskScorer.WORD_SCORE_SCALE so (weight/token_count)*scale is the word score contribution.
    WORD_SCORE_SCALE = 33

    def __init__(
        self,
        suspicious_word_weights: Dict[str, int] | None = None,
    ) -> None:
        self._suspicious_word_weights = dict(suspicious_word_weights) if suspicious_word_weights is not None \
                                        else dict(self.DEFAULT_SUSPICIOUS_WORD_WEIGHTS)
        self._suspicious_words: Set[str] = set(self._suspicious_word_weights)
        # Hebrew single-letter prefixes like ה (the), ו (and), ב (in), etc.
        # Used so words like "הקישור" are treated as "קישור".
        self._hebrew_prefixes: Set[str] = {"ה", "ו", "ב", "ל", "כ", "מ"}

    def _normalize_token_for_lookup(self, token: str) -> str:
        """
        Normalize a token for suspicious-word lookup.
        For Hebrew, strip a single-letter prefix like ה from the start
        so 'הקישור' is treated as 'קישור'.
        """
        if token in self._suspicious_words:
            return token
        if len(token) > 1 and token[0] in self._hebrew_prefixes:
            core = token[1:]
            if core in self._suspicious_words:
                return core
        return token

    def scan(self, text: str) -> List[ScanFinding]:
        tokens = normalize_and_tokenize(text)
        token_count = len(tokens)
        if token_count == 0:
            return []
        # One finding per distinct suspicious word; weight already includes ratio (vs message) and scale.
        normalized_tokens = [self._normalize_token_for_lookup(t) for t in tokens]
        counts: Counter[str] = Counter(t for t in normalized_tokens if t in self._suspicious_words)
        findings: List[ScanFinding] = []
        for word, count in counts.items():
            base_weight = self._suspicious_word_weights.get(word, 1)
            # (base * count / token_count) * scale so scorer can just sum and cap.
            weight = int(round((base_weight * count / token_count) * self.WORD_SCORE_SCALE))
            msg = f"Suspicious word: {word}" if count == 1 else f"Suspicious word: {word} (x{count})"
            findings.append(
                ScanFinding(
                    source=ScannerSource.WORD,
                    kind=FindingKind.SUSPICIOUS_WORD,
                    matched_text=word,
                    weight=weight,
                    message=msg,
                )
            )
        return findings
