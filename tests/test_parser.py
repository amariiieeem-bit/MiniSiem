import pytest

from minisiem.agent.parser import clean_ip, parse_windows_event

from .conftest import SAMPLES


def load(name: str) -> str:
    return (SAMPLES / name).read_text(encoding="utf-8")


def test_failed_logon_is_normalized():
    event = parse_windows_event(load("event_4625.xml"))
    assert event == {
        "timestamp": "2026-11-13T16:29:11Z",
        "host": "DESKTOP-TEST",
        "os": "windows",
        "event_type": "login_failure",
        "user": "admin",
        "src_ip": "203.0.113.50",
        "logon_type": 10,
        "reason": "wrong_password",
        "raw_id": 4625,
    }


def test_reason_falls_back_to_status_when_substatus_is_zero():
    event = parse_windows_event(load("event_4625_locked.xml"))
    assert event["reason"] == "account_locked"
    assert event["logon_type"] == 3


def test_successful_logon():
    event = parse_windows_event(load("event_4624.xml"))
    assert event["event_type"] == "login_success"
    assert event["reason"] is None
    assert event["user"] == "pc"


@pytest.mark.parametrize("sample", ["event_4624_service.xml", "event_4624_machine.xml"])
def test_noise_is_ignored(sample):
    """Service logons (type 5) and machine accounts (NAME$) are dropped."""
    assert parse_windows_event(load(sample)) is None


def test_other_event_ids_are_ignored():
    xml = load("event_4624.xml").replace("<EventID>4624<", "<EventID>4672<")
    assert parse_windows_event(xml) is None


@pytest.mark.parametrize("raw, expected", [
    ("::ffff:10.1.2.3", "10.1.2.3"),
    ("-", None),
    ("", None),
    (None, None),
    ("fe80::1", "fe80::1"),
    (" 192.168.1.1 ", "192.168.1.1"),
])
def test_clean_ip(raw, expected):
    assert clean_ip(raw) == expected
