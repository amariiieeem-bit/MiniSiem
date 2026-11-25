import sqlite3
from dataclasses import replace

from fastapi.testclient import TestClient

from minisiem.server.app import create_app
from minisiem.server.database import SCHEMA_VERSION, init_db

from .conftest import make_event, ts


def test_health_needs_no_key(cfg):
    with TestClient(create_app(cfg)) as c:
        r = c.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_api_key_is_required(cfg):
    with TestClient(create_app(cfg)) as c:
        assert c.get("/api/v1/alerts").status_code == 401
        assert c.get("/api/v1/alerts", headers={"X-API-Key": "wrong"}).status_code == 401
        assert c.post("/api/v1/events", json=[make_event(ts(0))]).status_code == 401


def test_open_mode_without_key(cfg):
    with TestClient(create_app(replace(cfg, api_key=None))) as c:
        assert c.get("/api/v1/alerts").status_code == 200


def test_invalid_events_are_rejected(client):
    bad_ts = make_event("13/11/2026 16:29")
    assert client.post("/api/v1/events", json=[bad_ts]).status_code == 422
    bad_type = make_event(ts(0)) | {"event_type": "hacked"}
    assert client.post("/api/v1/events", json=[bad_type]).status_code == 422
    unknown_field = make_event(ts(0)) | {"evil": 1}
    assert client.post("/api/v1/events", json=[unknown_field]).status_code == 422


def test_batch_size_limit(cfg):
    with TestClient(create_app(replace(cfg, max_batch_size=2)),
                    headers={"X-API-Key": cfg.api_key}) as c:
        r = c.post("/api/v1/events", json=[make_event(ts(i)) for i in range(3)])
    assert r.status_code == 413


def test_event_filters(client):
    client.post("/api/v1/events", json=[
        make_event(ts(0), user="alice"),
        make_event(ts(1), user="bob", event_type="login_success"),
        make_event(ts(2), user="alice", host="SRV-01"),
    ])
    assert len(client.get("/api/v1/events").json()) == 3
    assert [e["user"] for e in client.get("/api/v1/events", params={"user": "bob"}).json()] == ["bob"]
    assert len(client.get("/api/v1/events", params={"host": "SRV-01"}).json()) == 1
    assert len(client.get("/api/v1/events", params={"since": ts(1)}).json()) == 2
    newest = client.get("/api/v1/events", params={"limit": 1}).json()[0]
    assert newest["timestamp"] == ts(2)


def test_alert_triage(client):
    client.post("/api/v1/events", json=[make_event(ts(i)) for i in range(5)])
    alert = client.get("/api/v1/alerts").json()[0]
    r = client.patch(f"/api/v1/alerts/{alert['id']}", json={"status": "acknowledged"})
    assert r.status_code == 200 and r.json()["status"] == "acknowledged"
    assert client.get("/api/v1/alerts", params={"status": "open"}).json() == []
    assert client.patch("/api/v1/alerts/9999", json={"status": "resolved"}).status_code == 404
    assert client.patch(f"/api/v1/alerts/{alert['id']}",
                        json={"status": "deleted"}).status_code == 422


def test_stats_and_rules(client):
    client.post("/api/v1/events", json=[make_event(ts(i)) for i in range(5)])
    stats = client.get("/api/v1/stats").json()
    assert stats["events_total"] == 5
    assert stats["alerts_open"] == 1
    assert stats["alerts_by_severity"] == {"high": 1}
    names = {r["name"] for r in client.get("/api/v1/rules").json()}
    assert {"brute_force", "password_spray", "success_after_failures"} <= names


def test_v1_database_is_migrated(tmp_path):
    """A database created by the original Mini-SIEM keeps its data."""
    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    conn.executescript("""
        CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
            host TEXT NOT NULL, os TEXT NOT NULL, event_type TEXT NOT NULL, user TEXT,
            src_ip TEXT, logon_type INTEGER, reason TEXT, raw_id INTEGER);
        CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, rule TEXT NOT NULL,
            severity TEXT NOT NULL, host TEXT NOT NULL, src_ip TEXT NOT NULL,
            first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, count INTEGER NOT NULL,
            description TEXT);
        INSERT INTO events (timestamp, host, os, event_type) VALUES
            ('2026-11-13T16:29:11Z', 'PC', 'windows', 'login_failure');
        INSERT INTO alerts (rule, severity, host, src_ip, first_seen, last_seen, count)
            VALUES ('brute_force', 'high', 'PC', '1.2.3.4', 'a', 'b', 5);
    """)
    conn.commit()
    conn.close()

    init_db(db)
    init_db(db)  # idempotent

    conn = sqlite3.connect(db)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1
    assert conn.execute("SELECT status, mitre FROM alerts").fetchone() == ("open", "T1110")
    conn.close()
