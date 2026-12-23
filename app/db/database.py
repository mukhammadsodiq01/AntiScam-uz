from pathlib import Path
import sqlite3

DEFAULT_DB_PATH = Path(__file__).resolve().parents[2] / "data" / "antiscam.db"


def get_connection(db_path: Path | str = DEFAULT_DB_PATH) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path: Path | str = DEFAULT_DB_PATH) -> None:
    conn = get_connection(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scam_patterns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code TEXT UNIQUE NOT NULL,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                example_text TEXT NOT NULL,
                indicators_json TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                embedding_json TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS analysis_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_type TEXT NOT NULL,
                masked_text TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                scam_type TEXT NOT NULL,
                result_json TEXT NOT NULL,
                feedback TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def update_analysis_feedback(log_id: int, feedback: str) -> bool:
    if feedback not in ("correct", "wrong"):
        raise ValueError("feedback must be 'correct' or 'wrong'")
    conn = get_connection()
    try:
        cursor = conn.execute(
            "UPDATE analysis_logs SET feedback = ? WHERE id = ?",
            (feedback, log_id),
        )
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()
