"""
db.py
-----
SQLite persistence for the Insider Threat prototype. Uses the Python stdlib
`sqlite3` (no external dependency). Stores users, scored events/alerts, the
tamper-evident audit chain, and dispatched notifications so state survives
restarts.

In production, swap this for Postgres/TimescaleDB (structured events) +
OpenSearch (fast search/correlation). The function surface here is intentionally
small so that swap is localised to this module.
"""

import json
import os
import sqlite3
from datetime import datetime, timezone

DB_PATH = os.getenv("DB_PATH", os.path.join(os.path.dirname(__file__), "insider_threat.db"))

EVENT_FIELDS = [
    "user_id", "role", "timestamp", "action", "hour_of_day", "resource_sensitivity",
    "data_volume_mb", "is_privileged", "geo_location", "geo_risk", "device_trust_score",
    "failed_attempts", "session_duration_min", "ml_anomaly_score", "rule_score",
    "baseline_score", "risk_score", "decision",
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with get_conn() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                display_name TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT, role TEXT, timestamp TEXT, action TEXT,
                hour_of_day INTEGER, resource_sensitivity INTEGER, data_volume_mb REAL,
                is_privileged INTEGER, geo_location TEXT, geo_risk INTEGER,
                device_trust_score REAL, failed_attempts INTEGER, session_duration_min REAL,
                ml_anomaly_score REAL, rule_score INTEGER, baseline_score REAL,
                risk_score REAL, decision TEXT, reasons TEXT, created_at TEXT
            );
            CREATE TABLE IF NOT EXISTS audit_chain (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                hash TEXT, prev_hash TEXT, user_id TEXT, risk_score REAL,
                decision TEXT, timestamp TEXT, record_digest TEXT, canonical TEXT
            );
            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT, user_id TEXT, risk_score REAL, decision TEXT,
                channels TEXT, status TEXT, detail TEXT
            );
            """
        )


# ------------------------------------------------------------------- users
def count_users() -> int:
    with get_conn() as c:
        return c.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def insert_user(username: str, password_hash: str, role: str, display_name: str) -> None:
    with get_conn() as c:
        c.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, role, display_name) "
            "VALUES (?, ?, ?, ?)",
            (username, password_hash, role, display_name),
        )


def get_user(username: str) -> dict | None:
    with get_conn() as c:
        row = c.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        return dict(row) if row else None


# ------------------------------------------------------------------ events
def insert_event(result: dict) -> None:
    row = {f: result.get(f) for f in EVENT_FIELDS}
    row["reasons"] = json.dumps(result.get("reasons", []))
    row["created_at"] = _now()
    cols = ", ".join(row.keys())
    ph = ", ".join(["?"] * len(row))
    with get_conn() as c:
        c.execute(f"INSERT INTO events ({cols}) VALUES ({ph})", list(row.values()))


def _event_row_to_dict(row: sqlite3.Row) -> dict:
    d = dict(row)
    d["reasons"] = json.loads(d["reasons"]) if d.get("reasons") else []
    return d


def get_alerts(limit: int = 100) -> list[dict]:
    with get_conn() as c:
        rows = c.execute(
            "SELECT * FROM events ORDER BY risk_score DESC, id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [_event_row_to_dict(r) for r in rows]


def get_timeline(user_id: str) -> list[dict]:
    with get_conn() as c:
        rows = c.execute(
            "SELECT * FROM events WHERE user_id = ? ORDER BY id DESC", (user_id,)
        ).fetchall()
        return [_event_row_to_dict(r) for r in rows]


def all_events_ordered() -> list[dict]:
    """Chronological (insertion) order — used to warm per-user baselines on boot."""
    with get_conn() as c:
        rows = c.execute("SELECT * FROM events ORDER BY id ASC").fetchall()
        return [_event_row_to_dict(r) for r in rows]


def count_events() -> int:
    with get_conn() as c:
        return c.execute("SELECT COUNT(*) FROM events").fetchone()[0]


def dashboard_counts() -> dict:
    with get_conn() as c:
        total = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        high = c.execute(
            "SELECT COUNT(*) FROM events WHERE decision = 'BLOCK_AND_ESCALATE'"
        ).fetchone()[0]
        medium = c.execute(
            "SELECT COUNT(*) FROM events WHERE decision = 'STEP_UP_AUTH'"
        ).fetchone()[0]
        users = c.execute("SELECT COUNT(DISTINCT user_id) FROM events").fetchone()[0]
    return {"total_events": total, "high_risk": high, "medium_risk": medium,
            "low_risk": total - high - medium, "users_monitored": users}


# ------------------------------------------------------------- audit chain
def insert_audit(entry: dict) -> None:
    with get_conn() as c:
        c.execute(
            "INSERT INTO audit_chain (hash, prev_hash, user_id, risk_score, decision, "
            "timestamp, record_digest, canonical) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (entry["hash"], entry["prev_hash"], entry["user_id"], entry["risk_score"],
             entry["decision"], entry["timestamp"], entry["record_digest"],
             entry["_canonical"]),
        )


def get_audit_chain() -> list[dict]:
    with get_conn() as c:
        rows = c.execute("SELECT * FROM audit_chain ORDER BY seq ASC").fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["_canonical"] = d.pop("canonical")
        out.append(d)
    return out


# ----------------------------------------------------------- notifications
def insert_notification(user_id: str, risk_score: float, decision: str,
                        channels: list[str], status: str, detail: str) -> None:
    with get_conn() as c:
        c.execute(
            "INSERT INTO notifications (created_at, user_id, risk_score, decision, "
            "channels, status, detail) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (_now(), user_id, risk_score, decision, json.dumps(channels), status, detail),
        )


def get_notifications(limit: int = 50) -> list[dict]:
    with get_conn() as c:
        rows = c.execute(
            "SELECT * FROM notifications ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["channels"] = json.loads(d["channels"]) if d.get("channels") else []
        out.append(d)
    return out
