"""SQLite storage with versioned schema migrations."""
from __future__ import annotations

import logging
import sqlite3
from pathlib import Path

log = logging.getLogger(__name__)

SCHEMA_VERSION = 3


def connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")   # readers don't block the writer
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _migrate_v1(conn: sqlite3.Connection) -> None:
    """Initial schema (identical to the original Mini-SIEM, so old DBs are compatible)."""
    conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            host TEXT NOT NULL,
            os TEXT NOT NULL,
            event_type TEXT NOT NULL,
            user TEXT,
            src_ip TEXT,
            logon_type INTEGER,
            reason TEXT,
            raw_id INTEGER
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rule TEXT NOT NULL,
            severity TEXT NOT NULL,
            host TEXT NOT NULL,
            src_ip TEXT NOT NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            count INTEGER NOT NULL,
            description TEXT
        )
    """)


def _migrate_v2(conn: sqlite3.Connection) -> None:
    """Alerts get a triage status, a user, a MITRE id, and src_ip becomes optional."""
    conn.execute("ALTER TABLE events ADD COLUMN received_at TEXT")
    conn.execute("""
        CREATE TABLE alerts_new (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rule TEXT NOT NULL,
            severity TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
            status TEXT NOT NULL DEFAULT 'open'
                   CHECK (status IN ('open','acknowledged','resolved')),
            host TEXT NOT NULL,
            src_ip TEXT,
            user TEXT,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            count INTEGER NOT NULL,
            description TEXT,
            mitre TEXT,
            updated_at TEXT
        )
    """)
    conn.execute("""
        INSERT INTO alerts_new (id, rule, severity, host, src_ip, first_seen,
                                last_seen, count, description, mitre)
        SELECT id, rule, severity, host, src_ip, first_seen, last_seen, count,
               description, 'T1110' FROM alerts
    """)
    conn.execute("DROP TABLE alerts")
    conn.execute("ALTER TABLE alerts_new RENAME TO alerts")
    conn.execute("DROP INDEX IF EXISTS idx_events_lookup")
    conn.execute("CREATE INDEX idx_events_ip ON events (host, src_ip, event_type, timestamp)")
    conn.execute("CREATE INDEX idx_events_user ON events (host, user, event_type, timestamp)")
    conn.execute("CREATE INDEX idx_events_ts ON events (timestamp)")
    conn.execute("CREATE INDEX idx_alerts_dedup ON alerts (rule, host, src_ip, user, last_seen)")
    conn.execute("CREATE INDEX idx_alerts_status ON alerts (status, severity)")


def _migrate_v3(conn: sqlite3.Connection) -> None:
    """Account/audit events (actor, target, SID) and alert assignment + notes."""
    conn.execute("ALTER TABLE events ADD COLUMN subject_user TEXT")
    conn.execute("ALTER TABLE events ADD COLUMN target TEXT")
    conn.execute("ALTER TABLE events ADD COLUMN user_sid TEXT")
    conn.execute("ALTER TABLE alerts ADD COLUMN assignee TEXT")
    conn.execute("ALTER TABLE alerts ADD COLUMN note TEXT")
    conn.execute("CREATE INDEX idx_events_type ON events (event_type, timestamp)")
    conn.execute("CREATE INDEX idx_events_sid ON events (host, user_sid, event_type)")


MIGRATIONS = {1: _migrate_v1, 2: _migrate_v2, 3: _migrate_v3}


def purge_old_data(conn: sqlite3.Connection, retention_days: int, now: str) -> tuple[int, int]:
    """Delete events older than the retention period, and resolved alerts too.
    Open or acknowledged alerts are always kept. Returns (events, alerts) deleted."""
    if retention_days <= 0:
        return 0, 0
    from minisiem.timeutil import shift
    cutoff = shift(now, -retention_days * 86400)
    with conn:
        events = conn.execute("DELETE FROM events WHERE timestamp < ?", (cutoff,)).rowcount
        alerts = conn.execute("DELETE FROM alerts WHERE status='resolved' AND last_seen < ?",
                              (cutoff,)).rowcount
    return events, alerts


def init_db(db_path: Path) -> None:
    """Create the database or upgrade it to SCHEMA_VERSION."""
    conn = connect(db_path)
    try:
        current = conn.execute("PRAGMA user_version").fetchone()[0]
        if current == 0:
            # A database created by Mini-SIEM v1 has tables but no version number
            has_events = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='events'"
            ).fetchone()
            if has_events:
                current = 1
        for version in range(current + 1, SCHEMA_VERSION + 1):
            log.info("Migrating database %s to schema v%d", db_path, version)
            with conn:
                MIGRATIONS[version](conn)
                conn.execute(f"PRAGMA user_version = {version}")
    finally:
        conn.close()
