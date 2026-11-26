"""Mini-SIEM REST API (FastAPI).

Run with:  python -m minisiem server
Docs:      http://127.0.0.1:8000/docs
"""
from __future__ import annotations

import asyncio
import csv
import io
import logging
import secrets
import sqlite3
from contextlib import asynccontextmanager, suppress
from typing import Iterator, List, Optional

from fastapi import Body, Depends, FastAPI, HTTPException, Query, Security, status
from fastapi.responses import Response
from fastapi.security import APIKeyHeader

from minisiem import __version__
from minisiem.config import Settings, settings as default_settings
from minisiem.server import database, detection, notify
from minisiem.server.schemas import (
    AlertOut, AlertStatus, AlertUpdate, EventIn, EventOut, EventType,
    IngestResult, RuleOut, Severity, Stats,
)
from minisiem.timeutil import shift, utc_now

log = logging.getLogger("minisiem.server")
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)

EVENT_COLUMNS = ("timestamp", "host", "os", "event_type", "user", "src_ip", "logon_type",
                 "reason", "raw_id", "subject_user", "target", "user_sid")
ALERT_CSV_COLUMNS = ("id", "severity", "status", "rule", "mitre", "host", "src_ip", "user",
                     "count", "first_seen", "last_seen", "assignee", "note", "description")
RETENTION_INTERVAL = 6 * 3600  # seconds between automatic purges

TAGS = [
    {"name": "events", "description": "Ingest and search normalized security events."},
    {"name": "alerts", "description": "Alerts raised by the detection engine, and triage."},
    {"name": "system", "description": "Health, statistics and loaded detection rules."},
]


def create_app(cfg: Settings = default_settings) -> FastAPI:
    def run_retention() -> None:
        conn = database.connect(cfg.db_path)
        try:
            events, alerts = database.purge_old_data(conn, cfg.retention_days, utc_now())
            if events or alerts:
                log.info("Retention: deleted %d event(s) and %d resolved alert(s) older "
                         "than %d days", events, alerts, cfg.retention_days)
        finally:
            conn.close()

    async def retention_loop() -> None:
        while True:
            await asyncio.sleep(RETENTION_INTERVAL)
            try:
                await asyncio.to_thread(run_retention)
            except sqlite3.Error as err:
                log.error("Retention purge failed: %s", err)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        database.init_db(cfg.db_path)
        if cfg.api_key:
            log.info("API key authentication enabled")
        else:
            log.warning("MINISIEM_API_KEY is not set: the API is open to anyone "
                        "who can reach it. Set it before exposing the server.")
        log.info("Database: %s | retention: %s | webhook: %s | allowlist: %s",
                 cfg.db_path,
                 f"{cfg.retention_days} days" if cfg.retention_days > 0 else "keep forever",
                 f"on (>= {cfg.webhook_min_severity})" if cfg.webhook_url else "off",
                 ", ".join(cfg.allowlist_ips) or "none")
        task = None
        if cfg.retention_days > 0:
            run_retention()
            task = asyncio.create_task(retention_loop())
        yield
        if task:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

    app = FastAPI(
        title="Mini-SIEM API",
        version=__version__,
        description="Collects Windows security events (logons, account and group changes, "
                    "audit log clearing), correlates them and raises alerts mapped to "
                    "MITRE ATT&CK.\n\nAuthenticate with the `X-API-Key` header.",
        openapi_tags=TAGS,
        lifespan=lifespan,
    )

    # ------------------------------------------------------------------ deps
    def get_conn() -> Iterator[sqlite3.Connection]:
        conn = database.connect(cfg.db_path)
        try:
            yield conn
        finally:
            conn.close()

    def require_api_key(key: Optional[str] = Security(api_key_header)) -> None:
        if cfg.api_key and not (key and secrets.compare_digest(key, cfg.api_key)):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or missing API key",
                                headers={"WWW-Authenticate": "ApiKey"})

    auth = [Depends(require_api_key)]

    def select(table: str, filters: dict, order: str, limit: int,
               conn: sqlite3.Connection, since: Optional[str] = None) -> list[dict]:
        clauses = [f"{col}=?" for col, val in filters.items() if val is not None]
        params = [val for val in filters.values() if val is not None]
        if since:
            clauses.append("timestamp>=?" if table == "events" else "last_seen>=?")
            params.append(since)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = conn.execute(f"SELECT * FROM {table} {where} ORDER BY {order} LIMIT ?",
                            (*params, limit)).fetchall()
        return [dict(r) for r in rows]

    def fetch_alert(conn: sqlite3.Connection, alert_id: int) -> dict:
        row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
        return dict(row)

    # ---------------------------------------------------------------- routes
    @app.get("/health", tags=["system"])
    def health(conn: sqlite3.Connection = Depends(get_conn)):
        """Liveness check (no authentication)."""
        conn.execute("SELECT 1")
        return {"status": "ok", "version": __version__, "time": utc_now()}

    @app.post("/api/v1/events", response_model=IngestResult, tags=["events"],
              dependencies=auth, status_code=status.HTTP_201_CREATED)
    def ingest_events(events: List[EventIn] = Body(...),
                      conn: sqlite3.Connection = Depends(get_conn)):
        """Agents send a batch (list) of normalized events here."""
        if len(events) > cfg.max_batch_size:
            raise HTTPException(413, f"Batch too large (max {cfg.max_batch_size} events)")
        received_at = utc_now()
        with conn:  # a single transaction for the events and their alerts
            conn.executemany(
                f"INSERT INTO events ({', '.join(EVENT_COLUMNS)}, received_at) "
                f"VALUES ({', '.join('?' * (len(EVENT_COLUMNS) + 1))})",
                [(*(getattr(e, c) for c in EVENT_COLUMNS), received_at) for e in events],
            )
            touched, created = detection.run_detection(conn, cfg, events)
        if created:
            notify.notify_alerts([fetch_alert(conn, i) for i in created], cfg)
        log.info("Ingested %d event(s), %d alert(s) touched", len(events), len(touched))
        return IngestResult(received=len(events), alerts_triggered=touched)

    @app.get("/api/v1/events", response_model=List[EventOut], tags=["events"],
             dependencies=auth)
    def list_events(
        limit: int = Query(100, ge=1, le=10000),
        host: Optional[str] = None,
        event_type: Optional[EventType] = None,
        user: Optional[str] = None,
        src_ip: Optional[str] = None,
        since: Optional[str] = Query(None, description="UTC timestamp, inclusive"),
        conn: sqlite3.Connection = Depends(get_conn),
    ):
        """Most recent events first, with optional filters."""
        return select("events", {"host": host, "event_type": event_type, "user": user,
                                 "src_ip": src_ip},
                      "timestamp DESC, id DESC", limit, conn, since)

    @app.get("/api/v1/alerts", response_model=List[AlertOut], tags=["alerts"],
             dependencies=auth)
    def list_alerts(
        limit: int = Query(100, ge=1, le=10000),
        status_: Optional[AlertStatus] = Query(None, alias="status"),
        severity: Optional[Severity] = None,
        rule: Optional[str] = None,
        host: Optional[str] = None,
        since: Optional[str] = Query(None, description="last activity at or after (UTC)"),
        conn: sqlite3.Connection = Depends(get_conn),
    ):
        """Most recently active alerts first, with optional filters."""
        return select("alerts", {"status": status_, "severity": severity, "rule": rule,
                                 "host": host},
                      "last_seen DESC, id DESC", limit, conn, since)

    @app.get("/api/v1/alerts/export.csv", tags=["alerts"], dependencies=auth,
             response_class=Response,
             responses={200: {"content": {"text/csv": {}}, "description": "CSV file"}})
    def export_alerts(
        status_: Optional[AlertStatus] = Query(None, alias="status"),
        severity: Optional[Severity] = None,
        since: Optional[str] = None,
        conn: sqlite3.Connection = Depends(get_conn),
    ):
        """Download alerts as CSV (for reports or a spreadsheet)."""
        rows = select("alerts", {"status": status_, "severity": severity},
                      "last_seen DESC, id DESC", 100000, conn, since)
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=ALERT_CSV_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
        filename = f"minisiem-alerts-{utc_now()[:10]}.csv"
        # BOM so Excel opens accented characters correctly
        return Response("﻿" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{filename}"'})

    @app.get("/api/v1/alerts/{alert_id}", response_model=AlertOut, tags=["alerts"],
             dependencies=auth)
    def get_alert(alert_id: int, conn: sqlite3.Connection = Depends(get_conn)):
        return fetch_alert(conn, alert_id)

    @app.get("/api/v1/alerts/{alert_id}/events", response_model=List[EventOut],
             tags=["alerts"], dependencies=auth)
    def alert_events(alert_id: int, limit: int = Query(200, ge=1, le=5000),
                     conn: sqlite3.Connection = Depends(get_conn)):
        """Evidence for an investigation: the events on the alert's host, from its
        source IP and/or user, during its active period."""
        alert = fetch_alert(conn, alert_id)
        clauses, params = ["host=?", "timestamp>=?", "timestamp<=?"], [
            alert["host"], alert["first_seen"], alert["last_seen"]]
        if alert["src_ip"]:
            clauses.append("src_ip=?")
            params.append(alert["src_ip"])
        elif alert["user"]:
            # Also match by SID: local group events (4732) carry only the member's SID
            clauses.append("(user=? OR subject_user=? OR user_sid IN (SELECT user_sid FROM "
                           "events WHERE host=? AND user=? AND user_sid IS NOT NULL))")
            params += [alert["user"], alert["user"], alert["host"], alert["user"]]
        rows = conn.execute(
            f"SELECT * FROM events WHERE {' AND '.join(clauses)} "
            f"ORDER BY timestamp, id LIMIT ?", (*params, limit)).fetchall()
        return [dict(r) for r in rows]

    @app.patch("/api/v1/alerts/{alert_id}", response_model=AlertOut, tags=["alerts"],
               dependencies=auth)
    def update_alert(alert_id: int, update: AlertUpdate,
                     conn: sqlite3.Connection = Depends(get_conn)):
        """Triage an alert: change its status, assign it, or add a note."""
        changes = update.model_dump(exclude_unset=True)
        if not changes:
            raise HTTPException(422, "Nothing to update")
        if changes.get("status") is None:
            changes.pop("status", None)  # status cannot be cleared
        fetch_alert(conn, alert_id)
        assignments = ", ".join(f"{col}=?" for col in changes)
        with conn:
            conn.execute(f"UPDATE alerts SET {assignments}, updated_at=? WHERE id=?",
                         (*changes.values(), utc_now(), alert_id))
        log.info("Alert %d updated: %s", alert_id, changes)
        return fetch_alert(conn, alert_id)

    @app.get("/api/v1/rules", response_model=List[RuleOut], tags=["system"],
             dependencies=auth)
    def list_rules():
        """Detection rules currently loaded."""
        return [vars(r) for r in detection.RULES.values()]

    @app.get("/api/v1/stats", response_model=Stats, tags=["system"], dependencies=auth)
    def stats(conn: sqlite3.Connection = Depends(get_conn)):
        """Key figures for dashboards."""
        day_ago = shift(utc_now(), -86400)

        def one(sql: str, *params) -> int:
            return conn.execute(sql, params).fetchone()[0]

        def group(column: str) -> dict[str, int]:
            return {r[0]: r[1] for r in conn.execute(
                f"SELECT {column}, COUNT(*) FROM alerts GROUP BY {column}")}

        return Stats(
            events_total=one("SELECT COUNT(*) FROM events"),
            events_last_24h=one("SELECT COUNT(*) FROM events WHERE timestamp>=?", day_ago),
            failures_last_24h=one("SELECT COUNT(*) FROM events WHERE timestamp>=? "
                                  "AND event_type='login_failure'", day_ago),
            hosts=one("SELECT COUNT(DISTINCT host) FROM events"),
            alerts_open=one("SELECT COUNT(*) FROM alerts WHERE status='open'"),
            alerts_by_severity=group("severity"),
            alerts_by_status=group("status"),
        )

    return app


app = create_app()
