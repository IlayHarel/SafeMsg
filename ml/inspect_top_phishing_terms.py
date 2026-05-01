import joblib
import numpy as np
import re
from pathlib import Path

MODEL_PATH = "./phishing_tfidf_lr.joblib"

# Output files
OUT_DIR = Path("./out")
WORDS_TXT = OUT_DIR / "suspicious_words.txt"
PHRASES_TXT = OUT_DIR / "suspicious_phrases.txt"
WORDS_PY = OUT_DIR / "suspicious_words.py.txt"

# How many candidates to keep
MAX_WORDS = 120
MAX_PHRASES = 120

# Minimum coefficient to consider a feature "interesting"
MIN_COEF = 0.80

# Ignore very short terms
MIN_WORD_LEN = 4
MIN_PHRASE_TOKEN_LEN = 2

# Optional blacklist of boring / noisy words you probably do not want
BLACKLIST = {
    "http", "https", "www", "com", "net", "org",
    "mail", "email", "message", "dear", "hello", "hi",
    "thank", "thanks", "regards", "best", "team",
    "please", "attached", "subject", "re", "fw",
}

# Accept English and Hebrew letters + digits + spaces
TERM_ALLOWED_RE = re.compile(r"^[0-9A-Za-zא-ת ]+$")


def is_reasonable_word(term: str) -> bool:
    """Return True if the term looks like a useful single-word candidate."""
    if " " in term:
        return False

    if len(term) < MIN_WORD_LEN:
        return False

    if term in BLACKLIST:
        return False

    if not TERM_ALLOWED_RE.match(term):
        return False

    # Ignore all-digit terms
    if term.isdigit():
        return False

    # Ignore tokens that are mostly digits
    digit_count = sum(ch.isdigit() for ch in term)
    if digit_count > 0 and digit_count >= len(term) / 2:
        return False

    return True


def is_reasonable_phrase(term: str) -> bool:
    """Return True if the term looks like a useful phrase candidate."""
    if " " not in term:
        return False

    if not TERM_ALLOWED_RE.match(term):
        return False

    tokens = [t for t in term.split() if t]
    if len(tokens) < 2:
        return False

    # Avoid phrases made of tiny tokens only
    if any(len(t) < MIN_PHRASE_TOKEN_LEN for t in tokens):
        return False

    # Avoid phrases containing obvious boring words only
    if all(t in BLACKLIST for t in tokens):
        return False

    return True


def coef_to_weight(coef: float) -> int:
    """
    Convert model coefficient into a small integer weight for scanners.
    Keep it simple and explainable.
    """
    if coef >= 3.0:
        return 5
    if coef >= 2.2:
        return 4
    if coef >= 1.6:
        return 3
    if coef >= 1.1:
        return 2
    return 1


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # Load trained sklearn pipeline
    model = joblib.load(MODEL_PATH)

    # Get the vectorizer and classifier from the pipeline
    vectorizer = model.named_steps["tfidf"]
    classifier = model.named_steps["clf"]

    # Extract all feature names and coefficients
    feature_names = np.array(vectorizer.get_feature_names_out())
    coefs = classifier.coef_[0]

    # Sort features from highest phishing coefficient to lowest
    sorted_idx = np.argsort(coefs)[::-1]

    words: list[tuple[str, float, int]] = []
    phrases: list[tuple[str, float, int]] = []

    seen_words = set()
    seen_phrases = set()

    for idx in sorted_idx:
        term = feature_names[idx].strip()
        coef = float(coefs[idx])

        # Stop once we reach weak features
        if coef < MIN_COEF:
            break

        if is_reasonable_word(term):
            if term not in seen_words and len(words) < MAX_WORDS:
                words.append((term, coef, coef_to_weight(coef)))
                seen_words.add(term)
            continue

        if is_reasonable_phrase(term):
            if term not in seen_phrases and len(phrases) < MAX_PHRASES:
                phrases.append((term, coef, coef_to_weight(coef)))
                seen_phrases.add(term)
            continue

        if len(words) >= MAX_WORDS and len(phrases) >= MAX_PHRASES:
            break

    # Save words as TSV
    with WORDS_TXT.open("w", encoding="utf-8") as f:
        f.write("term\tcoef\tweight\n")
        for term, coef, weight in words:
            f.write(f"{term}\t{coef:.4f}\t{weight}\n")

    # Save phrases as TSV
    with PHRASES_TXT.open("w", encoding="utf-8") as f:
        f.write("term\tcoef\tweight\n")
        for term, coef, weight in phrases:
            f.write(f"{term}\t{coef:.4f}\t{weight}\n")

    # Save Python dict for direct copy-paste into WordScanner
    with WORDS_PY.open("w", encoding="utf-8") as f:
        f.write("SUSPICIOUS_WORDS = {\n")
        for term, coef, weight in words:
            f.write(f'    "{term}": {weight},  # coef={coef:.4f}\n')
        f.write("}\n")

    print(f"Saved {len(words)} words to: {WORDS_TXT}")
    print(f"Saved {len(phrases)} phrases to: {PHRASES_TXT}")
    print(f"Saved Python dict to: {WORDS_PY}")

    print("\nTop 20 suspicious words:")
    for i, (term, coef, weight) in enumerate(words[:20], start=1):
        print(f"{i:2d}. {term:<25} coef={coef:.4f} weight={weight}")

    print("\nTop 20 suspicious phrases:")
    for i, (term, coef, weight) in enumerate(phrases[:20], start=1):
        print(f"{i:2d}. {term:<35} coef={coef:.4f} weight={weight}")


if __name__ == "__main__":
    main()