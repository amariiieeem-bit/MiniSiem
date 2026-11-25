"""Normalize Windows Security events (XML) into the Mini-SIEM event format."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Optional, Union

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

LOGON_SUCCESS = 4624
LOGON_FAILURE = 4625
SUPPORTED_EVENT_IDS = (LOGON_SUCCESS, LOGON_FAILURE)

# NTSTATUS codes found in Status / SubStatus of event 4625
REASONS = {
    "0xc000006a": "wrong_password",
    "0xc0000064": "unknown_user",
    "0xc0000234": "account_locked",
    "0xc0000072": "account_disabled",
    "0xc000006f": "outside_logon_hours",
    "0xc0000070": "workstation_restricted",
    "0xc0000071": "password_expired",
    "0xc0000193": "account_expired",
    "0xc0000224": "password_must_change",
    "0xc000015b": "logon_type_not_granted",
}

# Logon types worth keeping: interactive, network, remote desktop (+ unlock/cached)
KEPT_LOGON_TYPES = {2, 3, 7, 10, 11}


def clean_ip(ip: Optional[str]) -> Optional[str]:
    """Return a usable IP, or None. '::ffff:1.2.3.4' becomes '1.2.3.4'."""
    if ip is None:
        return None
    ip = ip.strip()
    if ip in ("-", ""):
        return None
    if ip.lower().startswith("::ffff:"):
        ip = ip[7:]
    return ip


def _clean_user(user: Optional[str]) -> Optional[str]:
    if user is None or user.strip() in ("", "-"):
        return None
    return user.strip()


def parse_windows_event(event: Union[str, ET.Element]) -> Optional[dict]:
    """Turn one Windows event (XML text or Element) into our common format, or None
    if the event is not relevant."""
    root = ET.fromstring(event) if isinstance(event, str) else event

    event_id_node = root.find("e:System/e:EventID", NS)
    if event_id_node is None or not (event_id_node.text or "").strip().isdigit():
        return None
    event_id = int(event_id_node.text)
    if event_id not in SUPPORTED_EVENT_IDS:
        return None

    data = {d.get("Name"): d.text for d in root.findall("e:EventData/e:Data", NS)}

    try:
        logon_type = int(data.get("LogonType") or 0)
    except ValueError:
        return None
    if logon_type not in KEPT_LOGON_TYPES:
        return None

    time_node = root.find("e:System/e:TimeCreated", NS)
    host_node = root.find("e:System/e:Computer", NS)
    system_time = time_node.get("SystemTime") if time_node is not None else None
    if not system_time or host_node is None or not host_node.text:
        return None

    user = _clean_user(data.get("TargetUserName"))
    # Machine accounts (ending in $) are noise for logon monitoring
    if user and user.endswith("$"):
        return None

    normalized = {
        # "2026-11-12T14:03:27.1234567Z" -> "2026-11-12T14:03:27Z"
        "timestamp": system_time[:19] + "Z",
        "host": host_node.text,
        "os": "windows",
        "event_type": "login_failure" if event_id == LOGON_FAILURE else "login_success",
        "user": user,
        "src_ip": clean_ip(data.get("IpAddress")),
        "logon_type": logon_type,
        "reason": None,
        "raw_id": event_id,
    }

    if event_id == LOGON_FAILURE:
        # SubStatus is 0x0 for some failures (e.g. locked account):
        # the real reason is then in Status.
        sub = (data.get("SubStatus") or "").lower()
        if sub in ("", "0x0"):
            sub = (data.get("Status") or "").lower()
        normalized["reason"] = REASONS.get(sub, "other")

    return normalized
