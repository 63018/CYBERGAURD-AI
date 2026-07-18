"""
backend/database.py
====================
Thin, thread-safe SQLite persistence layer.

Design notes for teammates:
- We use `check_same_thread=False` because CyberGuard AI is inherently
  multi-threaded (traffic generator, monitor loop, dashboard, simulator all
  touch the DB). A module-level `threading.Lock` serializes writes so SQLite
  never raises "database is locked" errors under concurrent access.
- Four tables: logs, threats, mitigations, blocked_ips. Each mirrors a stage
  of the architecture: raw traffic -> AI threat decisions -> mitigation
  actions -> the enforced block-list.
"""

import json
import sqlite3
import threading
from contextlib import contextmanager
from typing import Any, Iterable, Optional

import config
from backend.logger import get_logger

logger = get_logger("backend.database")

_write_lock = threading.Lock()


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(config.DATABASE_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


_conn = _connect()


@contextmanager
def _cursor():
    """Context manager that yields a cursor and commits/rolls back safely."""
    with _write_lock:
        cur = _conn.cursor()
        try:
            yield cur
            _conn.commit()
        except Exception:
            _conn.rollback()
            raise
        finally:
            cur.close()


def init_db() -> None:
    """Create all tables if they do not already exist. Idempotent."""
    with _cursor() as cur:
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS logs (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                username TEXT,
                ip_address TEXT,
                request_type TEXT,
                bytes_transferred INTEGER,
                entropy REAL,
                risk_score REAL,
                is_anomaly INTEGER,
                source TEXT
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS threats (
                id TEXT PRIMARY KEY,
                log_id TEXT,
                timestamp TEXT NOT NULL,
                is_attack INTEGER,
                attack_type TEXT,
                severity TEXT,
                confidence REAL,
                reason TEXT,
                mitigation_action TEXT,
                risk_score REAL,
                ai_engine TEXT,
                username TEXT,
                ip_address TEXT,
                FOREIGN KEY (log_id) REFERENCES logs (id)
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS mitigations (
                id TEXT PRIMARY KEY,
                threat_id TEXT,
                timestamp TEXT NOT NULL,
                action TEXT,
                target TEXT,
                status TEXT,
                latency_ms REAL,
                details TEXT,
                FOREIGN KEY (threat_id) REFERENCES threats (id)
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS blocked_ips (
                ip_address TEXT PRIMARY KEY,
                reason TEXT,
                blocked_at TEXT,
                threat_id TEXT
            )
            """
        )
    logger.info("Database initialized at %s", config.DATABASE_PATH)


def insert_log(log_entry: dict) -> None:
    with _cursor() as cur:
        cur.execute(
            """
            INSERT OR REPLACE INTO logs
            (id, timestamp, username, ip_address, request_type,
             bytes_transferred, entropy, risk_score, is_anomaly, source)
            VALUES (:id, :timestamp, :username, :ip_address, :request_type,
                    :bytes_transferred, :entropy, :risk_score, :is_anomaly, :source)
            """,
            log_entry,
        )


def insert_threat(threat: dict) -> None:
    with _cursor() as cur:
        cur.execute(
            """
            INSERT OR REPLACE INTO threats
            (id, log_id, timestamp, is_attack, attack_type, severity,
             confidence, reason, mitigation_action, risk_score, ai_engine,
             username, ip_address)
            VALUES (:id, :log_id, :timestamp, :is_attack, :attack_type, :severity,
                    :confidence, :reason, :mitigation_action, :risk_score, :ai_engine,
                    :username, :ip_address)
            """,
            threat,
        )
    logger.warning(
        "Threat recorded [%s] type=%s severity=%s confidence=%.2f",
        threat["id"], threat["attack_type"], threat["severity"], threat["confidence"],
    )


def insert_mitigation(mitigation: dict) -> None:
    with _cursor() as cur:
        cur.execute(
            """
            INSERT OR REPLACE INTO mitigations
            (id, threat_id, timestamp, action, target, status, latency_ms, details)
            VALUES (:id, :threat_id, :timestamp, :action, :target, :status, :latency_ms, :details)
            """,
            mitigation,
        )


def upsert_blocked_ip(ip_address: str, reason: str, blocked_at: str, threat_id: str) -> None:
    with _cursor() as cur:
        cur.execute(
            """
            INSERT OR REPLACE INTO blocked_ips (ip_address, reason, blocked_at, threat_id)
            VALUES (?, ?, ?, ?)
            """,
            (ip_address, reason, blocked_at, threat_id),
        )


def is_ip_blocked(ip_address: str) -> bool:
    with _cursor() as cur:
        cur.execute("SELECT 1 FROM blocked_ips WHERE ip_address = ?", (ip_address,))
        return cur.fetchone() is not None


_DEFAULT_ORDER_BY = {
    "logs": "timestamp DESC",
    "threats": "timestamp DESC",
    "mitigations": "timestamp DESC",
    "blocked_ips": "blocked_at DESC",
}


def fetch_all(table: str, limit: int = 500, order_by: Optional[str] = None) -> list[dict]:
    """Generic fetch helper used heavily by the dashboard."""
    allowed_tables = {"logs", "threats", "mitigations", "blocked_ips"}
    if table not in allowed_tables:
        raise ValueError(f"Unknown table: {table}")
    if order_by is None:
        order_by = _DEFAULT_ORDER_BY[table]
    with _cursor() as cur:
        cur.execute(f"SELECT * FROM {table} ORDER BY {order_by} LIMIT ?", (limit,))
        rows = cur.fetchall()
        return [dict(row) for row in rows]


def count_rows(table: str) -> int:
    allowed_tables = {"logs", "threats", "mitigations", "blocked_ips"}
    if table not in allowed_tables:
        raise ValueError(f"Unknown table: {table}")
    with _cursor() as cur:
        cur.execute(f"SELECT COUNT(*) as c FROM {table}")
        return cur.fetchone()["c"]


def get_setting_json(path, default: Any) -> Any:
    """Read a small JSON file (used for blocked_ips.json mirror export)."""
    try:
        if path.exists():
            return json.loads(path.read_text())
    except Exception as exc:  # noqa: BLE001
        logger.error("Failed reading JSON settings file %s: %s", path, exc)
    return default


def write_setting_json(path, data: Any) -> None:
    try:
        path.write_text(json.dumps(data, indent=2, default=str))
    except Exception as exc:  # noqa: BLE001
        logger.error("Failed writing JSON settings file %s: %s", path, exc)
