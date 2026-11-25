import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

URL = "http://127.0.0.1:8000/events"


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_event(event_type, user, reason=None):
    return {
        "timestamp": now(),
        "host": "DEMO-PC",
        "os": "windows",
        "event_type": event_type,
        "user": user,
        "src_ip": "192.168.1.50",
        "logon_type": 10,
        "reason": reason,
        "raw_id": 4625 if event_type == "login_failure" else 4624,
    }


def send(events):
    req = urllib.request.Request(
        URL, data=json.dumps(events).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        resp.read()


try:
    print("Sending 6 failed logins...")
    for _ in range(6):
        send([make_event("login_failure", "admin", "wrong_password")])
        time.sleep(0.3)

    # 1 s is enough for the success to get a later timestamp than the failures
    time.sleep(1.5)
    print("Sending 1 successful login...")
    send([make_event("login_success", "admin")])
except urllib.error.HTTPError as err:
    sys.exit(f"Server rejected the events ({err.code}): {err.read().decode()}")
except OSError as err:
    sys.exit(f"Cannot reach the server at {URL} (is it running?): {err}")

print("Done. Open http://127.0.0.1:8000/alerts")
