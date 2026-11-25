"""End-to-end detection tests: events go in through the API, alerts come out."""
from .conftest import make_event, ts


def alerts(client, **params):
    return client.get("/api/v1/alerts", params=params).json()


def by_rule(client):
    return {a["rule"]: a for a in alerts(client)}


def test_few_failures_raise_nothing(client):
    client.post("/api/v1/events", json=[make_event(ts(i)) for i in range(4)])
    assert alerts(client) == []


def test_brute_force(client):
    r = client.post("/api/v1/events", json=[make_event(ts(i)) for i in range(5)])
    assert r.status_code == 201
    found = by_rule(client)
    assert set(found) == {"brute_force"}
    alert = found["brute_force"]
    assert alert["severity"] == "high"
    assert alert["count"] == 5
    assert alert["mitre"] == "T1110.001"
    assert alert["status"] == "open"
    assert alert["first_seen"] == ts(0) and alert["last_seen"] == ts(4)


def test_failures_outside_window_do_not_count(client):
    # 3 failures, then 3 more two minutes later: never 5 within 60 s
    events = [make_event(ts(i)) for i in range(3)]
    events += [make_event(ts(i, minute=2)) for i in range(3)]
    client.post("/api/v1/events", json=events)
    assert alerts(client) == []


def test_ongoing_attack_updates_the_same_alert(client):
    client.post("/api/v1/events", json=[make_event(ts(i)) for i in range(5)])
    client.post("/api/v1/events", json=[make_event(ts(10 + i)) for i in range(5)])
    found = alerts(client)
    assert len(found) == 1
    assert found[0]["count"] == 10
    assert found[0]["last_seen"] == ts(14)


def test_success_after_failures_is_critical(client):
    events = [make_event(ts(i)) for i in range(6)]
    events.append(make_event(ts(8), event_type="login_success"))
    client.post("/api/v1/events", json=events)
    found = by_rule(client)
    assert {"brute_force", "success_after_failures"} <= set(found)
    critical = found["success_after_failures"]
    assert critical["severity"] == "critical"
    assert critical["user"] == "admin"


def test_success_before_failures_is_not_compromise(client):
    events = [make_event(ts(0), event_type="login_success")]
    events += [make_event(ts(1 + i)) for i in range(5)]
    client.post("/api/v1/events", json=events)
    assert "success_after_failures" not in by_rule(client)


def test_password_spray(client):
    users = ["alice", "bob", "carol", "dave"]
    client.post("/api/v1/events",
                json=[make_event(ts(i), user=u) for i, u in enumerate(users)])
    found = by_rule(client)
    assert set(found) == {"password_spray"}
    assert found["password_spray"]["mitre"] == "T1110.003"


def test_locked_account_access(client):
    client.post("/api/v1/events", json=[
        make_event(ts(i), user="svc_backup", reason="account_locked", ip=None)
        for i in range(2)])
    found = by_rule(client)
    assert set(found) == {"locked_account_access"}
    assert found["locked_account_access"]["user"] == "svc_backup"
    assert found["locked_account_access"]["count"] == 2


def test_new_source_ip(client):
    office, unknown = "10.0.0.15", "185.220.101.4"
    client.post("/api/v1/events", json=[
        make_event(ts(0), event_type="login_success", user="jdoe", ip=office),
        make_event(ts(1), event_type="login_success", user="jdoe", ip=office),
    ])
    assert alerts(client) == []
    client.post("/api/v1/events", json=[
        make_event(ts(2), event_type="login_success", user="jdoe", ip=unknown)])
    found = by_rule(client)
    assert set(found) == {"new_source_ip"}
    assert found["new_source_ip"]["src_ip"] == unknown
    # The same IP again is no longer new
    client.post("/api/v1/events", json=[
        make_event(ts(3, minute=30), event_type="login_success", user="jdoe", ip=unknown)])
    assert len(alerts(client)) == 1


def test_resolved_alert_is_not_reopened_by_new_activity(client):
    client.post("/api/v1/events", json=[make_event(ts(i)) for i in range(5)])
    alert_id = alerts(client)[0]["id"]
    client.patch(f"/api/v1/alerts/{alert_id}", json={"status": "resolved"})
    client.post("/api/v1/events", json=[make_event(ts(10 + i)) for i in range(5)])
    found = alerts(client)
    assert len(found) == 2
    assert {a["status"] for a in found} == {"open", "resolved"}
