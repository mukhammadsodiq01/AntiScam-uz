import json
import math
from pathlib import Path

from google import genai

from app.config import settings
from app.db.database import DEFAULT_DB_PATH, get_connection
from app.schemas.analysis import MatchedPattern


def _resolve_db_path(db_path: Path | str | None) -> Path | str:
    return DEFAULT_DB_PATH if db_path is None else db_path


def _build_pattern_text(row) -> str:
    indicators: list[str] = []
    raw_indicators = row["indicators_json"]
    if raw_indicators:
        try:
            parsed = json.loads(raw_indicators)
            if isinstance(parsed, list):
                indicators = [str(item).strip() for item in parsed if str(item).strip()]
        except (json.JSONDecodeError, TypeError):
            indicators = []

    parts = [
        str(row["title"]).strip(),
        str(row["category"]).strip(),
        str(row["example_text"]).strip(),
        " ".join(indicators),
    ]
    return "\n".join(part for part in parts if part)


def get_embedding(text: str) -> list[float]:
    api_key = settings.gemini_api_key.strip()
    embedding_model = settings.gemini_embedding_model.strip()

    if not api_key:
        raise ValueError("gemini_api_key bo'sh bo'lishi mumkin emas")
    if not embedding_model:
        raise ValueError("gemini_embedding_model bo'sh bo'lishi mumkin emas")

    client = genai.Client(api_key=api_key)
    response = client.models.embed_content(
        model=embedding_model,
        contents=text,
    )
    embeddings = getattr(response, "embeddings", None)
    if not embeddings or embeddings[0].values is None:
        raise ValueError("Embedding javobi bo'sh qaytdi")

    return [float(value) for value in embeddings[0].values]


def cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0

    dot_product = 0.0
    norm_a_sq = 0.0
    norm_b_sq = 0.0
    for a, b in zip(vec_a, vec_b):
        dot_product += a * b
        norm_a_sq += a * a
        norm_b_sq += b * b

    if norm_a_sq == 0.0 or norm_b_sq == 0.0:
        return 0.0

    return dot_product / (math.sqrt(norm_a_sq) * math.sqrt(norm_b_sq))


def populate_missing_embeddings(db_path: Path | str | None = None) -> int:
    conn = get_connection(_resolve_db_path(db_path))
    try:
        rows = conn.execute(
            """
            SELECT id, title, category, example_text, indicators_json
            FROM scam_patterns
            WHERE embedding_json IS NULL OR TRIM(embedding_json) = ''
            ORDER BY id ASC
            """
        ).fetchall()

        updated_count = 0
        for row in rows:
            pattern_text = _build_pattern_text(row)
            vector = get_embedding(pattern_text)
            conn.execute(
                "UPDATE scam_patterns SET embedding_json = ? WHERE id = ?",
                (json.dumps(vector), row["id"]),
            )
            updated_count += 1

        if updated_count > 0:
            conn.commit()

        return updated_count
    finally:
        conn.close()


def find_similar_patterns(
    text: str,
    top_k: int = 3,
    min_score: float = 0.0,
    db_path: Path | str | None = None,
) -> list[MatchedPattern]:
    if not text or not text.strip() or top_k <= 0:
        return []

    query_vector = get_embedding(text)

    conn = get_connection(_resolve_db_path(db_path))
    try:
        rows = conn.execute(
            """
            SELECT id, title, category, embedding_json
            FROM scam_patterns
            WHERE embedding_json IS NOT NULL AND TRIM(embedding_json) != ''
            """
        ).fetchall()
    finally:
        conn.close()

    scored: list[tuple[float, MatchedPattern]] = []
    for row in rows:
        try:
            raw_vector = json.loads(row["embedding_json"])
            if not isinstance(raw_vector, list):
                continue
            pattern_vector = [float(value) for value in raw_vector]
        except (json.JSONDecodeError, TypeError, ValueError):
            continue

        score = cosine_similarity(query_vector, pattern_vector)
        if score < min_score:
            continue

        clamped_score = max(0.0, min(1.0, score))
        scored.append(
            (
                score,
                MatchedPattern(
                    pattern_id=int(row["id"]),
                    title=row["title"],
                    category=row["category"],
                    similarity=clamped_score,
                ),
            )
        )

    scored.sort(key=lambda item: item[0], reverse=True)
    return [item[1] for item in scored[:top_k]]
