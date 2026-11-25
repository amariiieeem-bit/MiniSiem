from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from minisiem.config import settings
from minisiem.server.app import create_app

SAMPLES = Path(__file__).parent / "samples"
API_KEY = "test-key"


@pytest.fixture
def cfg(tmp_path):
    return replace(settings, db_path=tmp_path / "test.db", api_key=API_KEY,
                   window_seconds=60, fail_threshold=5, spray_user_threshold=4,
                   alert_gap_seconds=300)


@pytest.fixture
def client(cfg):
    with TestClient(create_app(cfg), headers={"X-API-Key": API_KEY}) as c:
        yield c


def make_event(ts, event_type="login_failure", user="admin", ip="203.0.113.50",
               reason="wrong_password", host="DEMO-PC", logon_type=10):
    return {
        "timestamp": ts, "host": host, "os": "windows", "event_type": event_type,
        "user": user, "src_ip": ip, "logon_type": logon_type,
        "reason": reason if event_type == "login_failure" else None,
        "raw_id": 4625 if event_type == "login_failure" else 4624,
    }


def ts(second: int, minute: int = 0) -> str:
    """Timestamps on a fixed day, easy to reason about in tests."""
    return f"2026-11-25T10:{minute:02d}:{second:02d}Z"
