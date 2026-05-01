from __future__ import annotations

import re

_NON_WORD = re.compile(r"[^0-9A-Za-zא-ת]+", re.UNICODE)

def normalize_and_tokenize(text: str) -> list[str]:
    """
    Normalize text by:
    - Lowercasing
    - Stripping whitespace
    - Replacing non-word characters with a space
    - Splitting into tokens (words)
    - Filtering out empty tokens
    """
    if not text:
        return []
    s = text.lower().strip()
    s = _NON_WORD.sub(" ", s) # Replace non-word characters with a space
    return [t for t in s.split() if t]
