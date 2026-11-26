"""Account/audit detections, allowlist, triage, investigation, export, retention, webhook."""
import csv
import io
import sqlite3
from dataclasses import replace

from fastapi.testclient import TestClient

from minisiem.server import notify
from minisiem.server.app import create_app
from minisiem.server.database import connect, init_db, purge_old_data

from .conftest import API_KEY, make_event, ts


def account_event(t, event_type, user=None, subject="admin", target=None, sid=None,
                  host="DEMO-PC"):
    return {"timestamp": t, "host": host, "os": "windows", "event_type": event_type,
            "user": user, "subject_user": subject, "target": target, "user_sid": sid}


def rules(client):
    return {a["rule"]: a for a in client.get("/api/v1/alerts").json()}


# ------------------------------------------------------------- detections
def test_audit_log_cleared_is_critical(client):
    client.post("/api/v1/events", json=[account_event(ts(0), "audit_log_cleared")])
    alert = rules(client)["audit_log_cleared"]
    assert alert["severity"] == "critical"
    assert alert["mitre"] == "T1070.001"
    assert "admin" in alert["description"]


def test_account_lockout(client):
    client.post("/api/v1/events", json=[
        account_event(ts(0), "account_lockout", user="jdoe", target="ATTACKER-PC")])
    alert = rules(client)["account_lockout"]
    assert alert["severity"] == "medium" and alert["user"] == "jdoe"
    assert "ATTACKER-PC" in alert["description"]


def test_non_privileged_group_is_ignored(client):
    client.post("/api/v1/events", json=[
        account_event(ts(0), "group_member_added", user="bob", target="Utilisateurs")])
    assert rules(client) == {}


def test_admin_group_change_without_recent_creation(client):
    client.post("/api/v1/events", json=[
        account_event(ts(0), "group_member_added", user="bob", target="Administrators")])
    assert set(rules(client)) == {"privileged_group_change"}


def test_new_account_made_admin_is_correlated_by_sid(client):
    sid = "S-1-5-21-1-2-3-1005"
    client.post("/api/v1/events", json=[
        account_event(ts(0), "account_created", user="support_tmp", sid=sid)])
    # 4732 for a local account: no name, only the SID
    client.post("/api/v1/events", json=[
        account_event(ts(30), "group_member_added", user=sid, sid=sid,
                      target="Administrateurs")])
    found = rules(client)
    assert {"account_created", "privileged_group_change", "new_account_made_admin"} <= set(found)
    persistence = found["new_account_made_admin"]
    assert persistence["severity"] == "critical"
    assert persistence["user"] == "support_tmp"
    assert persistence["first_seen"] == ts(0) and persistence["last_seen"] == ts(30)
    # Evidence links both events, although the group event only carries the SID
    evidence = client.get(f"/api/v1/alerts/{persistence['id']}/events").json()
    assert [e["event_type"] for e in evidence] == ["account_created", "group_member_added"]


def test_old_account_made_admin_is_not_persistence(client):
    client.post("/api/v1/events", json=[
        account_event("2026-11-20T10:00:00Z", "account_created", user="olduser")])
    client.post("/api/v1/events", json=[
        account_event(ts(0), "group_member_added", user="olduser", target="Administrators")])
    assert "new_account_made_admin" not in rules(client)


def test_allowlisted_ip_raises_no_alert(cfg):
    cfg = replace(cfg, allowlist_ips=("10.0.0.0/8", "192.168.1.10"))
    with TestClient(create_app(cfg), headers={"X-API-Key": API_KEY}) as c:
        c.post("/api/v1/events", json=[make_event(ts(i), ip="10.20.30.40") for i in range(6)])
        c.post("/api/v1/events", json=[make_event(ts(i), ip="192.168.1.10") for i in range(6)])
        assert c.get("/api/v1/alerts").json() == []
        c.post("/api/v1/events", json=[make_event(ts(i), ip="192.168.1.11") for i in range(6)])
        assert len(c.get("/api/v1/alerts").json()) == 1


# ------------------------------------------------------------- triage & investigation
def test_assign_and_note_without_changing_status(client):
    client.post("/api/v1/events", json=[make_event(ts(i)) for i in range(5)])
    alert_id = client.get("/api/v1/alerts").json()[0]["id"]
    r = client.patch(f"/api/v1/alerts/{alert_id}",
                     json={"assignee": "analyst1", "note": "Blocked IP on the firewall"})
    body = r.json()
    assert r.status_code == 200
    assert body["status"] == "open"
    assert body["assignee"] == "analyst1"
    assert body["note"] == "Blocked IP on the firewall"
    assert client.patch(f"/api/v1/alerts/{alert_id}", json={}).status_code == 422


def test_alert_events_are_the_evidence(client):
    events = [make_event(ts(i)) for i in range(6)]
    events.append(make_event(ts(7), ip="198.51.100.1"))  # other IP: not evidence
    client.post("/api/v1/events", json=events)
    alert = rules(client)["brute_force"]
    evidence = client.get(f"/api/v1/alerts/{alert['id']}/events").json()
    assert len(evidence) == 6
    assert {e["src_ip"] for e in evidence} == {"203.0.113.50"}
    assert evidence[0]["timestamp"] <= evidence[-1]["timestamp"]
    assert client.get("/api/v1/alerts/999/events").status_code == 404


def test_csv_export(client):
    client.post("/api/v1/events", json=[make_event(ts(i)) for i in range(5)])
    r = client.get("/api/v1/alerts/export.csv")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    rows = list(csv.DictReader(io.StringIO(r.text.lstrip("﻿"))))
    assert len(rows) == 1 and rows[0]["rule"] == "brute_force"


# ------------------------------------------------------------- retention
def test_retention_keeps_open_alerts(tmp_path):
    db = tmp_path / "r.db"
    init_db(db)
    conn = connect(db)
    with conn:
        conn.execute("INSERT INTO events (timestamp, host, os, event_type) VALUES "
                     "('2026-01-01T00:00:00Z','PC','windows','login_failure'),"
                     "('2026-11-25T00:00:00Z','PC','windows','login_failure')")
        for status in ("open", "resolved"):
            conn.execute("INSERT INTO alerts (rule, severity, status, host, first_seen, "
                         "last_seen, count) VALUES ('brute_force','high',?,'PC',"
                         "'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z',5)", (status,))
    assert purge_old_data(conn, 30, "2026-11-26T00:00:00Z") == (1, 1)
    assert conn.execute("SELECT status FROM alerts").fetchall()[0][0] == "open"
    assert purge_old_data(conn, 0, "2026-11-26T00:00:00Z") == (0, 0)  # 0 = keep forever
    conn.close()


def test_fresh_database_has_v3_columns(tmp_path):
    db = tmp_path / "v3.db"
    init_db(db)
    conn = sqlite3.connect(db)
    assert {"assignee", "note"} <= {r[1] for r in conn.execute("PRAGMA table_info(alerts)")}
    assert {"subject_user", "target", "user_sid"} <= {
        r[1] for r in conn.execute("PRAGMA table_info(events)")}
    conn.close()


# ------------------------------------------------------------- webhook
def test_webhook_is_sent_for_new_high_alerts_only(cfg, monkeypatch):
    sent = []
    monkeypatch.setattr(notify, "_post", lambda url, payload: sent.append((url, payload)))
    monkeypatch.setattr(notify.threading, "Thread",
                        lambda target, args, **kw: type("T", (), {"start": lambda s: target(*args)})())
    cfg = replace(cfg, webhook_url="https://hooks.example/abc", webhook_min_severity="high")
    with TestClient(create_app(cfg), headers={"X-API-Key": API_KEY}) as c:
        c.post("/api/v1/events", json=[make_event(ts(i)) for i in range(5)])   # new high
        c.post("/api/v1/events", json=[make_event(ts(5))])                      # update only
        c.post("/api/v1/events", json=[                                          # medium
            account_event(ts(9), "account_lockout", user="jdoe")])
    assert len(sent) == 1
    url, payload = sent[0]
    assert url == "https://hooks.example/abc"
    assert payload["alert"]["rule"] == "brute_force"
    assert "HIGH" in payload["text"] and payload["content"]


def test_no_webhook_configured(cfg):
    assert not notify.should_notify({"severity": "critical"}, replace(cfg, webhook_url=None))
