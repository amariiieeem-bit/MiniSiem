"""Attack simulator: sends synthetic events to exercise every detection rule.

Use it for demos and to check a deployment end-to-end, never against a server
whose data matters (the events are fake).
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from minisiem.config import settings
from minisiem.timeutil import fmt_ts

HOST = "DEMO-PC"


class Clock:
    """Synthetic timestamps, one second apart, ending around 'now'."""

    def __init__(self, start_offset: int = 60):
        self.t = datetime.now(timezone.utc) - timedelta(seconds=start_offset)

    def tick(self, seconds: int = 1) -> str:
        self.t += timedelta(seconds=seconds)
        return fmt_ts(self.t)


def event(ts: str, event_type: str, user: str, ip: str, reason: str | None = None,
          logon_type: int = 10) -> dict:
    return {
        "timestamp": ts, "host": HOST, "os": "windows", "event_type": event_type,
        "user": user, "src_ip": ip, "logon_type": logon_type,
        "reason": reason if event_type == "login_failure" else None,
        "raw_id": 4625 if event_type == "login_failure" else 4624,
    }


def account_event(ts: str, event_type: str, raw_id: int, user: str | None = None,
                  subject: str | None = "admin", target: str | None = None,
                  sid: str | None = None) -> dict:
    return {"timestamp": ts, "host": HOST, "os": "windows", "event_type": event_type,
            "user": user, "raw_id": raw_id, "subject_user": subject, "target": target,
            "user_sid": sid}


def brute_force(clock: Clock) -> list[dict]:
    """6 wrong passwords on 'admin', then a success: brute_force + success_after_failures."""
    ip = "203.0.113.50"
    evs = [event(clock.tick(), "login_failure", "admin", ip, "wrong_password") for _ in range(6)]
    evs.append(event(clock.tick(2), "login_success", "admin", ip))
    return evs


def password_spray(clock: Clock) -> list[dict]:
    """One IP tries one password on many accounts: password_spray."""
    ip = "198.51.100.23"
    users = ["alice", "bob", "carol", "dave", "erin", "frank"]
    return [event(clock.tick(), "login_failure", u, ip,
                  "unknown_user" if u == "frank" else "wrong_password") for u in users]


def locked_account(clock: Clock) -> list[dict]:
    """'svc_backup' gets locked out, then attempts continue: account_lockout + locked_account_access."""
    ip = "192.0.2.77"
    evs = [account_event(clock.tick(), "account_lockout", 4740, "svc_backup",
                         subject="DEMO-PC$", target="ATTACKER-PC")]
    evs += [event(clock.tick(), "login_failure", "svc_backup", ip, "account_locked", 3)
            for _ in range(3)]
    return evs


def new_source_ip(clock: Clock) -> list[dict]:
    """'jdoe' always logs on from the office, then from an unknown IP: new_source_ip."""
    unknown = f"185.220.101.{random.randint(2, 254)}"  # a fresh IP so every run alerts
    evs = [event(clock.tick(), "login_success", "jdoe", "10.0.0.15") for _ in range(2)]
    evs.append(event(clock.tick(), "login_success", "jdoe", unknown))
    return evs


def persistence(clock: Clock) -> list[dict]:
    """A new account is created then added to Administrators: new_account_made_admin."""
    suffix = random.randint(100, 999)
    name, sid = f"support_{suffix}", f"S-1-5-21-1111-2222-3333-{suffix}"
    return [
        account_event(clock.tick(), "account_created", 4720, name, sid=sid),
        account_event(clock.tick(5), "group_member_added", 4732, sid, sid=sid,
                      target="Administrators"),
    ]


def log_clearing(clock: Clock) -> list[dict]:
    """The attacker wipes the Security log to hide traces: audit_log_cleared."""
    return [account_event(clock.tick(), "audit_log_cleared", 1102)]


def normal_activity(clock: Clock) -> list[dict]:
    """Background noise that must NOT raise alerts."""
    return [
        event(clock.tick(), "login_success", "pc", "127.0.0.1", logon_type=2),
        event(clock.tick(), "login_failure", "pc", "127.0.0.1", "wrong_password", 2),
        event(clock.tick(), "login_success", "pc", "127.0.0.1", logon_type=2),
    ]


SCENARIOS = {
    "normal": normal_activity,
    "brute-force": brute_force,
    "spray": password_spray,
    "lockout": locked_account,
    "new-ip": new_source_ip,
    "persistence": persistence,
    "log-clear": log_clearing,
}


def send(url: str, api_key: str | None, events: list[dict]) -> dict:
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(f"{url}/api/v1/events", data=json.dumps(events).encode(),
                                 headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


def build_parser(parser: argparse.ArgumentParser | None = None) -> argparse.ArgumentParser:
    p = parser or argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("scenario", nargs="?", default="all", choices=["all", *SCENARIOS],
                   help="scenario to play (default: all)")
    p.add_argument("--server", default=settings.server_url)
    p.add_argument("--api-key", default=settings.api_key)
    p.add_argument("--delay", type=float, default=0.2,
                   help="seconds between events, for a live-looking dashboard")
    return p


def run(args: argparse.Namespace) -> int:
    names = list(SCENARIOS) if args.scenario == "all" else [args.scenario]
    clock = Clock(start_offset=20 * len(names))
    try:
        for name in names:
            events = SCENARIOS[name](clock)
            print(f"> {name:<12} {SCENARIOS[name].__doc__.splitlines()[0]}")
            touched: set[int] = set()
            for ev in events:
                touched.update(send(args.server, args.api_key, [ev])["alerts_triggered"])
                time.sleep(args.delay)
            print(f"  {len(events)} events sent, alerts: {sorted(touched) or 'none'}")
    except urllib.error.HTTPError as err:
        print(f"Server rejected the events ({err.code}): {err.read().decode()}", file=sys.stderr)
        return 1
    except OSError as err:
        print(f"Cannot reach {args.server} (is the server running?): {err}", file=sys.stderr)
        return 1
    print(f"Done. Alerts: {args.server}/api/v1/alerts")
    return 0


def main(argv: list[str] | None = None) -> int:
    return run(build_parser().parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
