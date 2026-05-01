"""Tests for MessageCache, including SQLCipher-encrypted DB mode."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from phishing_server.api.dto import AnalysisResult, AnalysisStatus, ResultColor
from phishing_server.engine.message_cache import MessageCache


def test_message_cache_encrypted_roundtrip() -> None:
    result = AnalysisResult(
        status=AnalysisStatus.OK,
        score=5,
        color=ResultColor.GREEN,
        explanation="test",
        details=["a"],
    )
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "cache.sqlite"
        cache = MessageCache(str(db), max_entries=10, db_password="unit-test-secret")
        cache.set("hello world", result)
        again = MessageCache(str(db), max_entries=10, db_password="unit-test-secret")
        got = again.get("hello world")
        assert got is not None
        assert got.status == result.status
        assert got.score == result.score
        assert got.explanation == result.explanation
        assert got.details == result.details

        # Wrong key cannot decrypt the file (SQLCipher fails during first use / init).
        with pytest.raises(Exception):
            MessageCache(str(db), max_entries=10, db_password="wrong-password")
