import sqlite3
from contextlib import closing
from datetime import datetime, timedelta
from typing import List, Optional

from fastapi import FastAPI
from pydantic import BaseModel, field_validator

DB_FILE = "siem.db"
TS_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
WINDOW_SECONDS = 60       # time window to count events
FAIL_THRESHOLD = 5        # failures needed to raise brute_force
ALERT_GAP_SECONDS = 300   # events closer than this update the same alert

app = FastAPI(title="Mini-SIEM server")


class Event(BaseModel):
    timestamp: str
    host: str
    os: str
    event_type: str
    user: Optional[str] = None
    src_ip: Optional[str] = None
    logon_type: Optional[int] = None
    reason: Optional[str] = None
    raw_id: Optional[int] = None

    @field_validator("timestamp")
    @classmethod
    def check_timestamp(cls, value):
        # reject bad formats with a clear 422 instead of crashing detection
        datetime.strptime(value, TS_FORMAT)
        return value


def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with closing(get_db()) as conn, conn:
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
        # speeds up the window queries in run_detection
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_lookup "
            "ON events (host, src_ip, event_type, timestamp)"
        )


init_db()


def parse_ts(text):
    return datetime.strptime(text, TS_FORMAT)


def fmt_ts(moment):
    return moment.strftime(TS_FORMAT)


def raise_alert(conn, rule, severity, host, src_ip, first_seen, ts, count,
                description, event_types):
    """Create an alert, or update the open one for the same rule/host/IP."""
    cutoff = fmt_ts(parse_ts(ts) - timedelta(seconds=ALERT_GAP_SECONDS))
    row = conn.execute(
        "SELECT id, first_seen FROM alerts WHERE rule=? AND host=? AND src_ip=? "
        "AND last_seen>=? ORDER BY id DESC LIMIT 1",
        (rule, host, src_ip, cutoff),
    ).fetchone()

    if row:
        # running total of matching events since the alert started
        marks = ",".join("?" * len(event_types))
        total = conn.execute(
            f"SELECT COUNT(*) FROM events WHERE host=? AND src_ip=? "
            f"AND event_type IN ({marks}) AND timestamp>=? AND timestamp<=?",
            (host, src_ip, *event_types, row["first_seen"], ts),
        ).fetchone()[0]
        conn.execute(
            "UPDATE alerts SET last_seen=?, count=?, severity=?, description=? "
            "WHERE id=?",
            (ts, total, severity, description, row["id"]),
        )
    else:
        conn.execute(
            "INSERT INTO alerts (rule, severity, host, src_ip, first_seen, "
            "last_seen, count, description) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (rule, severity, host, src_ip, first_seen, ts, count, description),
        )


def run_detection(conn, events):
    """Check the recent activity of every (host, IP) pair in this batch."""
    latest = {}
    for e in events:
        if e.src_ip:
            key = (e.host, e.src_ip)
            if key not in latest or e.timestamp > latest[key]:
                latest[key] = e.timestamp

    for (host, src_ip), ts in latest.items():
        start = fmt_ts(parse_ts(ts) - timedelta(seconds=WINDOW_SECONDS))

        fail_row = conn.execute(
            "SELECT COUNT(*), MIN(timestamp) FROM events WHERE host=? AND src_ip=? "
            "AND event_type='login_failure' AND timestamp>=? AND timestamp<=?",
            (host, src_ip, start, ts),
        ).fetchone()
        fails, first_fail = fail_row[0], fail_row[1]

        if fails < FAIL_THRESHOLD:
            continue

        raise_alert(
            conn, "brute_force", "high", host, src_ip, first_fail, ts, fails,
            f"{fails} failed logins from {src_ip} on {host} "
            f"in {WINDOW_SECONDS}s (MITRE T1110)",
            ("login_failure",),
        )

        # only successes that come AFTER the first failure of the burst count
        successes = conn.execute(
            "SELECT COUNT(*) FROM events WHERE host=? AND src_ip=? "
            "AND event_type='login_success' AND timestamp>? AND timestamp<=?",
            (host, src_ip, first_fail, ts),
        ).fetchone()[0]

        if successes > 0:
            raise_alert(
                conn, "success_after_failures", "critical", host, src_ip,
                first_fail, ts,
                fails + successes,
                f"Successful login from {src_ip} on {host} after {fails} "
                f"failures: the account may be compromised (MITRE T1110)",
                ("login_failure", "login_success"),
            )


@app.post("/events")
def receive_events(events: List[Event]):
    """Agents send a batch (list) of events here."""
    with closing(get_db()) as conn, conn:
        conn.executemany(
            "INSERT INTO events (timestamp, host, os, event_type, user, "
            "src_ip, logon_type, reason, raw_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [(e.timestamp, e.host, e.os, e.event_type, e.user, e.src_ip,
              e.logon_type, e.reason, e.raw_id) for e in events],
        )
        run_detection(conn, events)
    return {"received": len(events)}


@app.get("/events")
def list_events(limit: int = 50):
    """Return the most recent events."""
    with closing(get_db()) as conn:
        rows = conn.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


@app.get("/alerts")
def list_alerts(limit: int = 50):
    """Return the most recent alerts."""
    with closing(get_db()) as conn:
        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]
