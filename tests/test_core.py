from pathlib import Path
import sqlite3

import pytest

from app.core import rate_limiter
from app.core.rate_limiter import RateLimiter
from app.core.text_normalizer import (
    extract_urls,
    has_apk_mention,
    mask_sensitive_data,
    normalize_text,
)
from app.db import database


@pytest.fixture
def temp_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_path = tmp_path / "test_antiscam.db"
    original_default = database.DEFAULT_DB_PATH
    original_get_connection = database.get_connection

    def patched_get_connection(path: Path | str = db_path) -> sqlite3.Connection:
        target = db_path if Path(path).resolve() == original_default.resolve() else path
        return original_get_connection(target)

    monkeypatch.setattr(database, "DEFAULT_DB_PATH", db_path)
    monkeypatch.setattr(database, "get_connection", patched_get_connection)
    database.init_db(db_path)
    return db_path


def _insert_analysis_log(db_path: Path, feedback: str | None = None) -> int:
    conn = sqlite3.connect(db_path)
    try:
        cursor = conn.execute(
            """
            INSERT INTO analysis_logs (
                source_type,
                masked_text,
                risk_score,
                risk_level,
                scam_type,
                result_json,
                feedback,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "text",
                "Test xabar 8600 **** **** 9012",
                85,
                "high",
                "phishing",
                "{}",
                feedback,
                "2026-01-01T00:00:00+00:00",
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)
    finally:
        conn.close()


def _fetch_feedback(db_path: Path, log_id: int) -> str | None:
    conn = sqlite3.connect(db_path)
    try:
        row = conn.execute(
            "SELECT feedback FROM analysis_logs WHERE id = ?",
            (log_id,),
        ).fetchone()
        return None if row is None else row[0]
    finally:
        conn.close()


def test_normalize_text_cleans_hidden_chars_and_whitespace() -> None:
    raw = "  Salom\u200b\u200c\u200d\u2060\ufeff   dunyo\n\tＡＢＣ  "
    assert normalize_text(raw) == "Salom dunyo ABC"


def test_normalize_text_empty_and_spaces_only() -> None:
    assert normalize_text("   \t\n\u200b  ") == ""


def test_extract_urls_various_formats_and_deduplicates() -> None:
    text = (
        "Batafsil: https://example.com/login, www.test.uz/promo! "
        "t.me/bonus_bot va fake-bank.xyz. Qayta: https://example.com/login)"
    )
    assert extract_urls(text) == [
        "https://example.com/login",
        "https://www.test.uz/promo",
        "https://t.me/bonus_bot",
        "https://fake-bank.xyz",
    ]


def test_extract_urls_ignores_plain_text_and_empty_scheme() -> None:
    assert extract_urls("Oddiy xabar, havola mavjud emas.") == []
    assert extract_urls("Yaroqsiz https:// va www.") == []


def test_mask_sensitive_data_masks_card_numbers() -> None:
    assert (
        mask_sensitive_data("Karta raqami: 8600 1234 5678 9012")
        == "Karta raqami: 8600 **** **** 9012"
    )
    assert (
        mask_sensitive_data("8600123456789012 va 9860-1111-2222-3333")
        == "8600 **** **** 9012 va 9860 **** **** 3333"
    )


def test_mask_sensitive_data_preserves_urls_and_masks_phone_otp() -> None:
    text = (
        "Havola https://site.uz/id/8600123456789012 "
        "tel: +998 90 123 45 67 kodingiz: 123456 "
        "karta: 8600 1234 5678 9012"
    )
    assert mask_sensitive_data(text) == (
        "Havola https://site.uz/id/8600123456789012 "
        "tel: +998 ** *** ** 67 kodingiz: ****** "
        "karta: 8600 **** **** 9012"
    )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Ilovani yuklab oling: bonus.apk", True),
        ("https://evil.xyz/files/update.APK?v=1", True),
        ("Fayl nomi: yangilanish.apk", True),
        ("Hisobot fayli: report.pdf", False),
        ("Oddiy xabarda apk sozi bor, lekin nuqta yoq", False),
        ("Arxiv: package.apks", False),
    ],
)
def test_has_apk_mention(text: str, expected: bool) -> None:
    assert has_apk_mention(text) is expected


def test_rate_limiter_allows_within_limit_and_blocks_with_retry_after(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = [100.0]
    monkeypatch.setattr(rate_limiter.time, "monotonic", lambda: now[0])

    limiter = RateLimiter(max_requests=2, window_seconds=60)

    assert limiter.check("user_1") == (True, 0)
    now[0] = 110.0
    assert limiter.check("user_1") == (True, 0)
    now[0] = 120.0
    allowed, retry_after = limiter.check("user_1")
    assert allowed is False
    assert retry_after == 40

    now[0] = 160.0
    assert limiter.check("user_1") == (True, 0)


def test_rate_limiter_isolates_different_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(rate_limiter.time, "monotonic", lambda: 500.0)

    limiter = RateLimiter(max_requests=2, window_seconds=30)

    assert limiter.check("user_a") == (True, 0)
    assert limiter.check("user_a") == (True, 0)
    allowed_a, retry_a = limiter.check("user_a")
    assert allowed_a is False
    assert retry_a == 30

    assert limiter.check("user_b") == (True, 0)
    assert limiter.check("user_b") == (True, 0)


def test_rate_limiter_invalid_params_raise_value_error() -> None:
    with pytest.raises(ValueError):
        RateLimiter(max_requests=0, window_seconds=60)
    with pytest.raises(ValueError):
        RateLimiter(max_requests=5, window_seconds=0)


def test_init_db_creates_expected_tables(temp_db: Path) -> None:
    database.init_db(temp_db)
    conn = sqlite3.connect(temp_db)
    try:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
    finally:
        conn.close()

    assert "scam_patterns" in tables
    assert "analysis_logs" in tables


def test_update_analysis_feedback_correct_and_wrong(temp_db: Path) -> None:
    log_id = _insert_analysis_log(temp_db)

    assert database.update_analysis_feedback(log_id, "correct") is True
    assert _fetch_feedback(temp_db, log_id) == "correct"

    assert database.update_analysis_feedback(log_id, "wrong") is True
    assert _fetch_feedback(temp_db, log_id) == "wrong"


def test_update_analysis_feedback_nonexistent_id_returns_false(temp_db: Path) -> None:
    assert database.update_analysis_feedback(999999, "correct") is False


def test_update_analysis_feedback_invalid_value_raises_value_error(
    temp_db: Path,
) -> None:
    log_id = _insert_analysis_log(temp_db, feedback="correct")

    with pytest.raises(ValueError):
        database.update_analysis_feedback(log_id, "invalid")

    assert _fetch_feedback(temp_db, log_id) == "correct"
