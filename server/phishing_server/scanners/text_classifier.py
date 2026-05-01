from __future__ import annotations

from typing import List, Optional
from pathlib import Path

import joblib

from ..engine.findings import ScanFinding, ScannerSource, FindingKind
from ..utils.logger import get_logger
from .base import BaseScanner


class TextClassifierScanner(BaseScanner):
    """
    Scanner that uses a trained ML model to estimate
    whether a message looks like a phishing email.

    The model is expected to be a scikit-learn Pipeline
    saved with joblib, for example:
    - TfidfVectorizer
    - LogisticRegression

    This scanner does not try to explain every feature in detail.
    It simply returns a finding when the phishing probability
    passes a threshold.
    """

    def __init__(
        self,
        model_path: str | None = None,
        phishing_label: str = "Phishing Email",
        threshold: float = 0.70,
    ) -> None:
        self._logger = get_logger(__name__)
        if model_path is None:
            # Default: model under project_root/ml/phishing_tfidf_lr.joblib (works when running python server/run.py)
            project_root = Path(__file__).resolve().parents[3]
            model_path = str(project_root / "ml" / "phishing_tfidf_lr.joblib")
        try:
            self._model = joblib.load(model_path)
        except Exception as e:
            # If the model cannot be loaded, disable this scanner but keep the server running.
            self._logger.warning("ml_text_classifier_disabled model_load_error=%s", type(e).__name__)
            self._model = None
        self._phishing_label = phishing_label
        self._threshold = threshold

    def _get_phishing_probability(self, text: str) -> Optional[float]:
        """
        Return the phishing probability as a float between 0 and 1.

        If predict_proba is not supported, fall back to predict().
        """
        if not text or self._model is None:
            return None

        if hasattr(self._model, "predict_proba"):
            probabilities = self._model.predict_proba([text])[0]
            classes = list(self._model.classes_)

            if self._phishing_label in classes:
                phishing_index = classes.index(self._phishing_label)
            else:
                # Fallback: if the expected label is missing,
                # assume the positive class is index 1 when possible.
                phishing_index = 1 if len(classes) > 1 else 0

            return float(probabilities[phishing_index])

        # Fallback for models without predict_proba
        prediction = str(self._model.predict([text])[0])
        if prediction == self._phishing_label:
            return 1.0
        return 0.0

    def scan(self, text: str) -> List[ScanFinding]:
        """
        Analyze the text and return a suspicious finding
        if the phishing probability is high enough.
        """
        probability = self._get_phishing_probability(text)
        if probability is None:
            return []

        if probability < self._threshold:
            return []

        # Convert probability into a simple integer weight.
        # Example:
        # 0.70 -> 7
        # 0.91 -> 9
        weight = max(1, min(10, int(round(probability * 10))))

        return [
            ScanFinding(
                source=ScannerSource.ML,
                kind=FindingKind.SUSPICIOUS_ML,
                matched_text="ML phishing classifier",
                weight=weight,
                message=f"ML model flagged the message as suspicious (phishing probability: {probability:.2f})",
            )
        ]