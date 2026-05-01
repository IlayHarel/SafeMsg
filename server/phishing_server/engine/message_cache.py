from __future__ import annotations

import hashlib
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import sqlcipher3.dbapi2 as sqlcipher  # type: ignore[import-untyped]

from ..api.dto import AnalysisResult, AnalysisStatus, ResultColor


class MessageCache:
    """
    SQLite-backed cache for analyzed messages (SQLCipher encrypted).

    Key is SHA-256 of normalized message text.
    Value is AnalysisResult.
    If it gets too full, we kick out the oldest stuff first.

    Encryption key is derived (SHA-256) from db_password (UTF-8).
    """

    def __init__(
        self,
        db_path: str,
        max_entries: int = 2000,
        db_password: str = "",
    ) -> None:
        pwd = (db_password or "").strip()
        if not pwd:
            raise ValueError("db_password is required — the message cache DB is always encrypted.")
        self._db_path = Path(db_path)
        self._max_entries = max(1, int(max_entries))
        self._db_password = pwd
        self._lock = threading.Lock()
        self._ensure_db()

    @staticmethod
    def _normalize_text(text: str) -> str:
        return (text or "").strip()

    def _key_for_text(self, text: str) -> str:
        normalized = self._normalize_text(text)
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()

    @staticmethod
    def _copy_result(result: AnalysisResult) -> AnalysisResult:
        # Return a copy so callers cannot mutate cached state accidentally.
        return AnalysisResult(
            status=result.status,
            score=int(result.score),
            color=result.color,
            explanation=str(result.explanation),
            details=list(result.details),
        )

    @contextmanager
    def _connect(self) -> Iterator[Any]:
        key_hex = hashlib.sha256(self._db_password.encode("utf-8")).hexdigest()
        with sqlcipher.connect(str(self._db_path)) as conn:
            conn.execute(f"PRAGMA key = \"x'{key_hex}'\"")
            conn.row_factory = sqlcipher.Row
            yield conn

    def _ensure_db(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS message_cache (
                    message_hash TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    color TEXT NOT NULL,
                    explanation TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    updated_at REAL NOT NULL
                )
                """
            )
            conn.commit()

    @staticmethod
    def _details_to_json(details: list[str]) -> str:
        import json
        return json.dumps(details, ensure_ascii=False)

    @staticmethod
    def _details_from_json(raw: str) -> list[str]:
        import json
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return [str(x) for x in parsed]
        except Exception:
            pass
        return []

    @staticmethod
    def _result_from_row(row: Any) -> AnalysisResult:
        return AnalysisResult(
            status=AnalysisStatus(str(row["status"])),
            score=int(row["score"]),
            color=ResultColor(str(row["color"])),
            explanation=str(row["explanation"]),
            details=MessageCache._details_from_json(str(row["details_json"])),
        )

    def _prune_if_needed(self, conn: Any) -> None:
        row = conn.execute("SELECT COUNT(*) AS c FROM message_cache").fetchone()
        count = int(row["c"]) if row else 0
        if count <= self._max_entries:
            return
        delete_count = count - self._max_entries
        conn.execute(
            """
            DELETE FROM message_cache
            WHERE message_hash IN (
                SELECT message_hash
                FROM message_cache
                ORDER BY updated_at ASC
                LIMIT ?
            )
            """,
            (delete_count,),
        )

    def get(self, text: str) -> AnalysisResult | None:
        key = self._key_for_text(text)
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    """
                    SELECT status, score, color, explanation, details_json
                    FROM message_cache
                    WHERE message_hash = ?
                    LIMIT 1
                    """,
                    (key,),
                ).fetchone()
                if row is None:
                    return None
                now = time.time()
                conn.execute(
                    "UPDATE message_cache SET updated_at = ? WHERE message_hash = ?",
                    (now, key),
                )
                conn.commit()
                return self._copy_result(self._result_from_row(row))

    def set(self, text: str, result: AnalysisResult) -> None:
        key = self._key_for_text(text)
        safe = self._copy_result(result)
        now = time.time()
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO message_cache (
                        message_hash, status, score, color, explanation, details_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        key,
                        safe.status.value,
                        int(safe.score),
                        safe.color.value,
                        safe.explanation,
                        self._details_to_json(list(safe.details)),
                        now,
                    ),
                )
                self._prune_if_needed(conn)
                conn.commit()
