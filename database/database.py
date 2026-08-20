# Database module reserved for scan history.
# SQLite/SQLAlchemy can be added in the next phase.
import sqlite3
from pathlib import Path
from datetime import datetime


BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "phishguard.db"


def init_db():
    connection = sqlite3.connect(DATABASE_PATH)

    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_type TEXT NOT NULL,
            target TEXT NOT NULL,
            threat TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()


def add_scan(
    scan_type,
    target,
    threat,
    risk_score,
    risk_level
):
    connection = sqlite3.connect(DATABASE_PATH)

    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO scan_history
        (scan_type, target, threat, risk_score, risk_level, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        scan_type,
        target,
        threat,
        risk_score,
        risk_level,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    connection.commit()
    connection.close()


def get_history(limit=20):
    connection = sqlite3.connect(DATABASE_PATH)

    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute("""
        SELECT *
        FROM scan_history
        ORDER BY id DESC
        LIMIT ?
    """, (limit,))

    rows = cursor.fetchall()

    connection.close()

    return [dict(row) for row in rows]


def get_statistics():
    connection = sqlite3.connect(DATABASE_PATH)

    cursor = connection.cursor()

    cursor.execute(
        "SELECT COUNT(*) FROM scan_history"
    )

    total = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*)
        FROM scan_history
        WHERE threat = 'LIKELY SAFE'
    """)

    safe = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*)
        FROM scan_history
        WHERE threat = 'SUSPICIOUS'
    """)

    suspicious = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*)
        FROM scan_history
        WHERE threat = 'PHISHING'
    """)

    phishing = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*)
        FROM scan_history
        WHERE threat = 'UNKNOWN'
    """)

    unknown = cursor.fetchone()[0]

    connection.close()

    return {
        "total": total,
        "safe": safe,
        "suspicious": suspicious,
        "phishing": phishing,
        "unknown": unknown
    }