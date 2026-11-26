"""Correlation engine: turns stored events into alerts.

Each rule is a small function that looks at recent activity for one entity
(a source IP or a user on a host) and returns Findings. Findings are then
de-duplicated into alerts: a new finding updates the open alert for the same
rule/host/IP/user instead of creating a new one, as long as the activity
continues within ``alert_gap_seconds``.
"""
from __future__ import annotations

import ipaddress
import logging
import sqlite3
from functools import lru_cache
from dataclasses import dataclass, field
from typing import Callable, Iterable

from minisiem.config import Settings
from minisiem.timeutil import shift, utc_now

log = logging.getLogger(__name__)

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
LOOPBACK = {"127.0.0.1", "::1", "localhost"}

# Group names (English and French Windows) whose membership grants high privileges
PRIVILEGED_GROUPS = {
    "administrators", "administrateurs",
    "domain admins", "admins du domaine",
    "enterprise admins", "administrateurs de l'entreprise",
    "schema admins", "administrateurs du schéma",
    "backup operators", "opérateurs de sauvegarde",
    "remote desktop users", "utilisateurs du bureau à distance",
}
NEW_ACCOUNT_LOOKBACK = 24 * 3600  # an account this young being made admin is suspicious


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
        RuleInfo("account_lockout", "medium", "T1110",
                 "An account was locked out after too many failed logons"),
        RuleInfo("account_created", "medium", "T1136.001",
                 "A new user account was created"),
        RuleInfo("privileged_group_change", "high", "T1098",
                 "An account was added to a privileged group (e.g. Administrators)"),
        RuleInfo("new_account_made_admin", "critical", "T1136.001",
                 "A recently created account was added to a privileged group: persistence"),
        RuleInfo("audit_log_cleared", "critical", "T1070.001",
                 "The Security audit log was cleared: an attacker may be hiding traces"),
    )
}


@lru_cache(maxsize=32)
def _networks(entries: tuple[str, ...]) -> tuple:
    nets = []
    for entry in entries:
        try:
            nets.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            log.warning("Ignoring invalid allowlist entry %r", entry)
    return tuple(nets)


def is_allowlisted(ip: str | None, cfg: Settings) -> bool:
    """True if `ip` is in MINISIEM_ALLOWLIST_IPS (single IPs or CIDR ranges)."""
    if not ip or not cfg.allowlist_ips:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == net.version and addr in net
               for net in _networks(cfg.allowlist_ips))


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
    if (event.event_type != "login_success" or not event.user or not event.src_ip
            or event.src_ip in LOOPBACK or is_allowlisted(event.src_ip, cfg)):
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


def _single_event_finding(rule: str, event, description: str, event_type: str,
                          user: str | None = None) -> Finding:
    info = RULES[rule]
    return Finding(info.name, info.severity, event.host, None, user,
                   event.timestamp, event.timestamp, 1, description, info.mitre,
                   {"host": event.host, **({"user": user} if user else {})}, (event_type,))


def rule_account_lockout(conn: sqlite3.Connection, cfg: Settings, event) -> list[Finding]:
    if event.event_type != "account_lockout" or not event.user:
        return []
    origin = f" (failed logons came from {event.target})" if event.target else ""
    return [_single_event_finding(
        "account_lockout", event,
        f"Account '{event.user}' was locked out on {event.host}{origin}",
        "account_lockout", user=event.user)]


def rule_account_created(conn: sqlite3.Connection, cfg: Settings, event) -> list[Finding]:
    if event.event_type != "account_created" or not event.user:
        return []
    by = f" by '{event.subject_user}'" if event.subject_user else ""
    return [_single_event_finding(
        "account_created", event,
        f"New account '{event.user}' created on {event.host}{by}",
        "account_created", user=event.user)]


def rule_privileged_group(conn: sqlite3.Connection, cfg: Settings, event) -> list[Finding]:
    if (event.event_type != "group_member_added" or not event.target
            or event.target.lower() not in PRIVILEGED_GROUPS):
        return []
    member = event.user or event.user_sid or "unknown"
    by = f" by '{event.subject_user}'" if event.subject_user else ""
    findings = [_single_event_finding(
        "privileged_group_change", event,
        f"'{member}' was added to privileged group '{event.target}' on {event.host}{by}",
        "group_member_added", user=member)]

    # Correlation: was this account created recently on the same host?
    since = shift(event.timestamp, -NEW_ACCOUNT_LOOKBACK)
    match_col, match_val = ("user_sid", event.user_sid) if event.user_sid else ("user", member)
    created = conn.execute(
        f"SELECT MIN(timestamp) AS ts, MAX(user) AS user FROM events WHERE host=? "
        f"AND event_type='account_created' AND {match_col}=? AND timestamp>=? AND timestamp<=?",
        (event.host, match_val, since, event.timestamp),
    ).fetchone()
    if created["ts"]:
        name = created["user"] or member
        info = RULES["new_account_made_admin"]
        findings.append(Finding(
            info.name, info.severity, event.host, None, name, created["ts"],
            event.timestamp, 2,
            f"Account '{name}' was created at {created['ts'][11:19]} and added to "
            f"'{event.target}' at {event.timestamp[11:19]} on {event.host}{by}: "
            f"likely attacker persistence",
            info.mitre, {"host": event.host, match_col: match_val},
            ("account_created", "group_member_added")))
    return findings


def rule_audit_log_cleared(conn: sqlite3.Connection, cfg: Settings, event) -> list[Finding]:
    if event.event_type != "audit_log_cleared":
        return []
    by = f" by '{event.subject_user}'" if event.subject_user else ""
    return [_single_event_finding(
        "audit_log_cleared", event,
        f"The Security audit log was cleared on {event.host}{by}",
        "audit_log_cleared", user=event.subject_user)]


IpRule = Callable[[sqlite3.Connection, Settings, str, str, str], list[Finding]]
EventRule = Callable[[sqlite3.Connection, Settings, object], list[Finding]]

IP_RULES: list[IpRule] = [rule_ip_failures]
EVENT_RULES: list[EventRule] = [
    rule_locked_account, rule_new_source_ip, rule_account_lockout, rule_account_created,
    rule_privileged_group, rule_audit_log_cleared,
]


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


def run_detection(conn: sqlite3.Connection, cfg: Settings,
                  events: Iterable) -> tuple[list[int], list[int]]:
    """Evaluate every rule against a freshly stored batch.
    Returns (ids of alerts created or updated, ids of alerts newly created)."""
    events = list(events)
    latest: dict[tuple[str, str], str] = {}
    for e in events:
        if e.src_ip and not is_allowlisted(e.src_ip, cfg):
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

    touched, created = [], []
    for finding in findings:
        alert_id, is_new = upsert_alert(conn, cfg, finding)
        if alert_id not in touched:
            touched.append(alert_id)
        if is_new:
            created.append(alert_id)
    return touched, created
