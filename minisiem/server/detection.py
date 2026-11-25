"""Correlation engine: turns stored events into alerts.

Each rule is a small function that looks at recent activity for one entity
(a source IP or a user on a host) and returns Findings. Findings are then
de-duplicated into alerts: a new finding updates the open alert for the same
rule/host/IP/user instead of creating a new one, as long as the activity
continues within ``alert_gap_seconds``.
"""
from __future__ import annotations

import logging
import sqlite3
from dataclasses import dataclass, field
from typing import Callable, Iterable

from minisiem.config import Settings
from minisiem.timeutil import shift, utc_now

log = logging.getLogger(__name__)

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
LOOPBACK = {"127.0.0.1", "::1", "localhost"}


@dataclass
class Finding:
    rule: str
    severity: str
    host: str
    src_ip: str | None
    user: str | None
    first_seen: str
    last_seen: str
    count: int
    description: str
    mitre: str
    # Used to recompute the running total when an existing alert is updated
    count_filter: dict = field(default_factory=dict)
    event_types: tuple = ("login_failure",)


@dataclass(frozen=True)
class RuleInfo:
    name: str
    severity: str
    mitre: str
    summary: str


RULES: dict[str, RuleInfo] = {
    r.name: r for r in (
        RuleInfo("brute_force", "high", "T1110.001",
                 "Many failed logins from one IP against few accounts"),
        RuleInfo("password_spray", "high", "T1110.003",
                 "Failed logins from one IP against many different accounts"),
        RuleInfo("success_after_failures", "critical", "T1110",
                 "Successful login from an IP that was brute-forcing: likely compromise"),
        RuleInfo("locked_account_access", "medium", "T1110",
                 "Repeated attempts on a locked account"),
        RuleInfo("new_source_ip", "low", "T1078",
                 "Successful login for a user from an IP never seen for that user"),
    )
}


# --------------------------------------------------------------------------- #
# Rules scoped to a (host, source IP) pair
# --------------------------------------------------------------------------- #
def rule_ip_failures(conn: sqlite3.Connection, cfg: Settings,
                     host: str, src_ip: str, ts: str) -> list[Finding]:
    start = shift(ts, -cfg.window_seconds)
    row = conn.execute(
        "SELECT COUNT(*) AS fails, COUNT(DISTINCT user) AS users, MIN(timestamp) AS first "
        "FROM events WHERE host=? AND src_ip=? AND event_type='login_failure' "
        "AND timestamp>=? AND timestamp<=?",
        (host, src_ip, start, ts),
    ).fetchone()
    fails, users, first = row["fails"], row["users"], row["first"]
    findings: list[Finding] = []
    ip_filter = {"host": host, "src_ip": src_ip}

    if users >= cfg.spray_user_threshold:
        info = RULES["password_spray"]
        findings.append(Finding(
            info.name, info.severity, host, src_ip, None, first, ts, fails,
            f"{fails} failed logins on {users} different accounts from {src_ip} "
            f"on {host} within {cfg.window_seconds}s (password spraying)",
            info.mitre, ip_filter,
        ))
    elif fails >= cfg.fail_threshold:
        info = RULES["brute_force"]
        findings.append(Finding(
            info.name, info.severity, host, src_ip, None, first, ts, fails,
            f"{fails} failed logins from {src_ip} on {host} within "
            f"{cfg.window_seconds}s",
            info.mitre, ip_filter,
        ))
    else:
        return findings

    # A success that comes AFTER the first failure of the burst = likely compromise
    success = conn.execute(
        "SELECT COUNT(*) AS n, MAX(user) AS user FROM events WHERE host=? AND src_ip=? "
        "AND event_type='login_success' AND timestamp>? AND timestamp<=?",
        (host, src_ip, first, ts),
    ).fetchone()
    if success["n"]:
        info = RULES["success_after_failures"]
        findings.append(Finding(
            info.name, info.severity, host, src_ip, success["user"], first, ts,
            fails + success["n"],
            f"Successful login as '{success['user']}' from {src_ip} on {host} "
            f"after {fails} failures: the account may be compromised",
            info.mitre, ip_filter, ("login_failure", "login_success"),
        ))
    return findings


# --------------------------------------------------------------------------- #
# Rules scoped to a single event of the batch
# --------------------------------------------------------------------------- #
def rule_locked_account(conn: sqlite3.Connection, cfg: Settings, event) -> list[Finding]:
    if event.event_type != "login_failure" or event.reason != "account_locked" or not event.user:
        return []
    info = RULES["locked_account_access"]
    start = shift(event.timestamp, -cfg.window_seconds)
    row = conn.execute(
        "SELECT COUNT(*) AS n, MIN(timestamp) AS first FROM events WHERE host=? AND user=? "
        "AND event_type='login_failure' AND reason='account_locked' "
        "AND timestamp>=? AND timestamp<=?",
        (event.host, event.user, start, event.timestamp),
    ).fetchone()
    return [Finding(
        info.name, info.severity, event.host, event.src_ip, event.user,
        row["first"], event.timestamp, row["n"],
        f"{row['n']} login attempt(s) on locked account '{event.user}' on {event.host}"
        + (f" from {event.src_ip}" if event.src_ip else ""),
        info.mitre,
        {"host": event.host, "user": event.user, "reason": "account_locked"},
    )]


def rule_new_source_ip(conn: sqlite3.Connection, cfg: Settings, event) -> list[Finding]:
    if (event.event_type != "login_success" or not event.user
            or not event.src_ip or event.src_ip in LOOPBACK):
        return []
    row = conn.execute(
        "SELECT SUM(src_ip=?) AS same, SUM(src_ip IS NOT NULL AND src_ip<>?) AS other "
        "FROM events WHERE host=? AND user=? AND event_type='login_success' AND timestamp<?",
        (event.src_ip, event.src_ip, event.host, event.user, event.timestamp),
    ).fetchone()
    # Only meaningful once we know the user's usual IPs
    if (row["same"] or 0) > 0 or (row["other"] or 0) == 0:
        return []
    info = RULES["new_source_ip"]
    return [Finding(
        info.name, info.severity, event.host, event.src_ip, event.user,
        event.timestamp, event.timestamp, 1,
        f"'{event.user}' logged on to {event.host} from a new IP address {event.src_ip}",
        info.mitre,
        {"host": event.host, "user": event.user, "src_ip": event.src_ip},
        ("login_success",),
    )]


IpRule = Callable[[sqlite3.Connection, Settings, str, str, str], list[Finding]]
EventRule = Callable[[sqlite3.Connection, Settings, object], list[Finding]]

IP_RULES: list[IpRule] = [rule_ip_failures]
EVENT_RULES: list[EventRule] = [rule_locked_account, rule_new_source_ip]


# --------------------------------------------------------------------------- #
# Alert storage
# --------------------------------------------------------------------------- #
def _running_total(conn: sqlite3.Connection, f: Finding, since: str) -> int:
    clauses = [f"{col}=?" for col in f.count_filter]
    params = list(f.count_filter.values())
    marks = ",".join("?" * len(f.event_types))
    sql = (f"SELECT COUNT(*) FROM events WHERE {' AND '.join(clauses)} "
           f"AND event_type IN ({marks}) AND timestamp>=? AND timestamp<=?")
    return conn.execute(sql, (*params, *f.event_types, since, f.last_seen)).fetchone()[0]


def upsert_alert(conn: sqlite3.Connection, cfg: Settings, f: Finding) -> tuple[int, bool]:
    """Create an alert or update the matching open one. Returns (id, created)."""
    cutoff = shift(f.last_seen, -cfg.alert_gap_seconds)
    row = conn.execute(
        "SELECT id, first_seen, severity, count FROM alerts WHERE rule=? AND host=? "
        "AND src_ip IS ? AND user IS ? AND status<>'resolved' AND last_seen>=? "
        "ORDER BY id DESC LIMIT 1",
        (f.rule, f.host, f.src_ip, f.user, cutoff),
    ).fetchone()
    now = utc_now()
    if row:
        total = max(_running_total(conn, f, row["first_seen"]), row["count"])
        severity = max(row["severity"], f.severity, key=SEVERITY_ORDER.__getitem__)
        conn.execute(
            "UPDATE alerts SET last_seen=MAX(last_seen, ?), count=?, severity=?, "
            "description=?, updated_at=? WHERE id=?",
            (f.last_seen, total, severity, f.description, now, row["id"]),
        )
        return row["id"], False
    cur = conn.execute(
        "INSERT INTO alerts (rule, severity, status, host, src_ip, user, first_seen, "
        "last_seen, count, description, mitre, updated_at) "
        "VALUES (?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (f.rule, f.severity, f.host, f.src_ip, f.user, f.first_seen, f.last_seen,
         f.count, f.description, f.mitre, now),
    )
    log.warning("ALERT [%s] %s: %s", f.severity.upper(), f.rule, f.description)
    return cur.lastrowid, True


def run_detection(conn: sqlite3.Connection, cfg: Settings, events: Iterable) -> list[int]:
    """Evaluate every rule against a freshly stored batch. Returns touched alert ids."""
    events = list(events)
    latest: dict[tuple[str, str], str] = {}
    for e in events:
        if e.src_ip:
            key = (e.host, e.src_ip)
            if key not in latest or e.timestamp > latest[key]:
                latest[key] = e.timestamp

    findings: list[Finding] = []
    for (host, src_ip), ts in latest.items():
        for ip_rule in IP_RULES:
            findings.extend(ip_rule(conn, cfg, host, src_ip, ts))
    for event in events:
        for event_rule in EVENT_RULES:
            findings.extend(event_rule(conn, cfg, event))

    touched = []
    for finding in findings:
        alert_id, _ = upsert_alert(conn, cfg, finding)
        if alert_id not in touched:
            touched.append(alert_id)
    return touched
