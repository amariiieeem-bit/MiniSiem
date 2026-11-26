"""Normalize Windows Security events (XML) into the Mini-SIEM event format.

Supported events
----------------
4624  successful logon              -> login_success
4625  failed logon                  -> login_failure
4740  account locked out            -> account_lockout
4720  user account created          -> account_created
4726  user account deleted          -> account_deleted
4728 / 4732 / 4756  member added to a security-enabled group -> group_member_added
1102  security audit log cleared    -> audit_log_cleared
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Optional, Union

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

LOGON_SUCCESS = 4624
LOGON_FAILURE = 4625

EVENT_TYPES = {
    4624: "login_success",
    4625: "login_failure",
    4740: "account_lockout",
    4720: "account_created",
    4726: "account_deleted",
    4728: "group_member_added",   # global group
    4732: "group_member_added",   # local group (e.g. Administrators)
    4756: "group_member_added",   # universal group
    1102: "audit_log_cleared",
}
SUPPORTED_EVENT_IDS = tuple(EVENT_TYPES)
LOGON_EVENT_IDS = (LOGON_SUCCESS, LOGON_FAILURE)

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

# Logon types worth keeping: interactive, network, unlock, remote desktop, cached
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


def _clean(value: Optional[str]) -> Optional[str]:
    if value is None or value.strip() in ("", "-"):
        return None
    return value.strip()


def _sid(value: Optional[str]) -> Optional[str]:
    """S-1-0-0 is the 'NULL SID' Windows writes when the account is unknown."""
    value = _clean(value)
    return None if value == "S-1-0-0" else value


def _member_name(raw: Optional[str]) -> Optional[str]:
    """MemberName is a DN ('CN=John,OU=..') for domain accounts, '-' for local ones."""
    raw = _clean(raw)
    if raw and raw.upper().startswith("CN="):
        return raw.split(",", 1)[0][3:]
    return raw


def _event_data(root: ET.Element) -> dict:
    data = {d.get("Name"): d.text for d in root.findall("e:EventData/e:Data", NS)}
    # 1102 stores its fields under <UserData><LogFileCleared xmlns="..."> instead
    user_data = root.find("e:UserData", NS)
    if user_data is not None:
        for child in user_data:
            for field in child:
                data[field.tag.split("}", 1)[-1]] = field.text
    return data


def parse_windows_event(event: Union[str, ET.Element]) -> Optional[dict]:
    """Turn one Windows event (XML text or Element) into our common format, or None
    if the event is not relevant."""
    root = ET.fromstring(event) if isinstance(event, str) else event

    event_id_node = root.find("e:System/e:EventID", NS)
    if event_id_node is None or not (event_id_node.text or "").strip().isdigit():
        return None
    event_id = int(event_id_node.text)
    if event_id not in EVENT_TYPES:
        return None

    time_node = root.find("e:System/e:TimeCreated", NS)
    host_node = root.find("e:System/e:Computer", NS)
    system_time = time_node.get("SystemTime") if time_node is not None else None
    if not system_time or host_node is None or not host_node.text:
        return None

    data = _event_data(root)
    normalized = {
        # "2026-11-12T14:03:27.1234567Z" -> "2026-11-12T14:03:27Z"
        "timestamp": system_time[:19] + "Z",
        "host": host_node.text,
        "os": "windows",
        "event_type": EVENT_TYPES[event_id],
        "user": None,
        "src_ip": None,
        "logon_type": None,
        "reason": None,
        "raw_id": event_id,
        "subject_user": _clean(data.get("SubjectUserName")),
        "target": None,
        "user_sid": None,
    }

    if event_id in LOGON_EVENT_IDS:
        try:
            logon_type = int(data.get("LogonType") or 0)
        except ValueError:
            return None
        if logon_type not in KEPT_LOGON_TYPES:
            return None
        user = _clean(data.get("TargetUserName"))
        if user and user.endswith("$"):   # machine accounts are noise here
            return None
        normalized.update(user=user, src_ip=clean_ip(data.get("IpAddress")),
                          logon_type=logon_type, user_sid=_sid(data.get("TargetUserSid")),
                          subject_user=None)
        if event_id == LOGON_FAILURE:
            # SubStatus is 0x0 for some failures (e.g. locked account):
            # the real reason is then in Status.
            sub = (data.get("SubStatus") or "").lower()
            if sub in ("", "0x0"):
                sub = (data.get("Status") or "").lower()
            normalized["reason"] = REASONS.get(sub, "other")

    elif event_id in (4720, 4726, 4740):
        user = _clean(data.get("TargetUserName"))
        if user and user.endswith("$"):
            return None
        normalized.update(user=user, user_sid=_sid(data.get("TargetSid")))
        if event_id == 4740:
            # For 4740, TargetDomainName holds the machine the lockout came from
            normalized["target"] = _clean(data.get("TargetDomainName"))

    elif event_id in (4728, 4732, 4756):
        sid = _sid(data.get("MemberSid"))
        normalized.update(user=_member_name(data.get("MemberName")) or sid,
                          user_sid=sid, target=_clean(data.get("TargetUserName")))

    # 1102: only subject_user (who cleared the log) is meaningful
    return normalized
