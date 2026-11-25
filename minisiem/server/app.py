"""Mini-SIEM REST API (FastAPI).

Run with:  python -m minisiem server
Docs:      http://127.0.0.1:8000/docs
"""
from __future__ import annotations

import logging
import secrets
import sqlite3
from contextlib import asynccontextmanager
from typing import Iterator, List, Optional

from fastapi import Body, Depends, FastAPI, HTTPException, Query, Security, status
from fastapi.security import APIKeyHeader

from minisiem import __version__
from minisiem.config import Settings, settings as default_settings
from minisiem.server import database, detection
from minisiem.server.schemas import (
    AlertOut, AlertStatus, AlertUpdate, EventIn, EventOut, EventType,
    IngestResult, RuleOut, Severity, Stats,
)
from minisiem.timeutil import shift, utc_now

log = logging.getLogger("minisiem.server")
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def create_app(cfg: Settings = default_settings) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_: FastAPI):
        database.init_db(cfg.db_path)
        if cfg.api_key:
            log.info("API key authentication enabled")
        else:
            log.warning("MINISIEM_API_KEY is not set: the API is open to anyone "
                        "who can reach it. Set it before exposing the server.")
        log.info("Database: %s", cfg.db_path)
        yield

    app = FastAPI(
        title="Mini-SIEM API",
        version=__version__,
        description="Collects Windows logon events, correlates them and raises "
                    "alerts mapped to MITRE ATT&CK.",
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
            clauses.append("timestamp>=?")
            params.append(since)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = conn.execute(f"SELECT * FROM {table} {where} ORDER BY {order} LIMIT ?",
                            (*params, limit)).fetchall()
        return [dict(r) for r in rows]

    # ---------------------------------------------------------------- routes
    @app.get("/health", tags=["system"])
    def health(conn: sqlite3.Connection = Depends(get_conn)):
        conn.execute("SELECT 1")
        return {"status": "ok", "version": __version__, "time": utc_now()}

    @app.post("/api/v1/events", response_model=IngestResult, tags=["events"],
              dependencies=auth, status_code=status.HTTP_201_CREATED)
    def ingest_events(events: List[EventIn] = Body(...),
                      conn: sqlite3.Connection = Depends(get_conn)):
        """Agents send a batch (list) of normalized events here."""
        if len(events) > cfg.max_batch_size:
            raise HTTPException(413,  # Content Too Large
                                f"Batch too large (max {cfg.max_batch_size} events)")
        received_at = utc_now()
        with conn:  # a single transaction for the events and their alerts
            conn.executemany(
                "INSERT INTO events (timestamp, host, os, event_type, user, src_ip, "
                "logon_type, reason, raw_id, received_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(e.timestamp, e.host, e.os, e.event_type, e.user, e.src_ip,
                  e.logon_type, e.reason, e.raw_id, received_at) for e in events],
            )
            touched = detection.run_detection(conn, cfg, events)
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
        conn: sqlite3.Connection = Depends(get_conn),
    ):
        """Most recently active alerts first, with optional filters."""
        return select("alerts", {"status": status_, "severity": severity, "rule": rule,
                                 "host": host},
                      "last_seen DESC, id DESC", limit, conn)

    @app.get("/api/v1/alerts/{alert_id}", response_model=AlertOut, tags=["alerts"],
             dependencies=auth)
    def get_alert(alert_id: int, conn: sqlite3.Connection = Depends(get_conn)):
        row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
        return dict(row)

    @app.patch("/api/v1/alerts/{alert_id}", response_model=AlertOut, tags=["alerts"],
               dependencies=auth)
    def update_alert(alert_id: int, update: AlertUpdate,
                     conn: sqlite3.Connection = Depends(get_conn)):
        """Triage an alert: acknowledge it or mark it resolved."""
        with conn:
            cur = conn.execute("UPDATE alerts SET status=?, updated_at=? WHERE id=?",
                               (update.status, utc_now(), alert_id))
        if cur.rowcount == 0:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
        log.info("Alert %d set to %s", alert_id, update.status)
        return dict(conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone())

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
