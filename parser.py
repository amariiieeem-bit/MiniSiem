import xml.etree.ElementTree as ET
from pathlib import Path

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

REASONS = {
    "0xc000006a": "wrong_password",
    "0xc0000064": "unknown_user",
    "0xc0000234": "account_locked",
    "0xc0000072": "account_disabled",
}

# Login types worth keeping: keyboard, network, remote desktop
KEPT_LOGON_TYPES = {2, 3, 10}


def clean_ip(ip):
    """Return a usable IP, or None. '::ffff:1.2.3.4' becomes '1.2.3.4'."""
    if ip in (None, "-", ""):
        return None
    if ip.lower().startswith("::ffff:"):
        ip = ip[7:]
    return ip


def parse_windows_event(xml_text):
    """Turn one Windows event (XML) into our common format, or None."""
    root = ET.fromstring(xml_text)

    event_id_node = root.find("e:System/e:EventID", NS)
    if event_id_node is None or not event_id_node.text:
        return None
    event_id = int(event_id_node.text)
    if event_id not in (4624, 4625):
        return None

    data = {
        d.get("Name"): d.text
        for d in root.findall("e:EventData/e:Data", NS)
    }

    try:
        logon_type = int(data.get("LogonType") or 0)
    except ValueError:
        return None
    if logon_type not in KEPT_LOGON_TYPES:
        return None

    system_time = root.find("e:System/e:TimeCreated", NS).get("SystemTime")

    event = {
        # "2026-11-12T14:03:27.1234567Z" -> "2026-11-12T14:03:27Z"
        "timestamp": system_time[:19] + "Z",
        "host": root.find("e:System/e:Computer", NS).text,
        "os": "windows",
        "event_type": "login_failure" if event_id == 4625 else "login_success",
        "user": data.get("TargetUserName"),
        "src_ip": clean_ip(data.get("IpAddress")),
        "logon_type": logon_type,
        "reason": None,
        "raw_id": event_id,
    }

    if event_id == 4625:
        # SubStatus is 0x0 for some failures (e.g. locked account):
        # the real reason is then in Status.
        sub = (data.get("SubStatus") or "").lower()
        if sub in ("", "0x0"):
            sub = (data.get("Status") or "").lower()
        event["reason"] = REASONS.get(sub, "other")

    return event


if __name__ == "__main__":
    import json
    sample = Path(__file__).resolve().parent.parent / "samples" / "event_4625.xml"
    with open(sample, encoding="utf-8-sig") as f:
        print(json.dumps(parse_windows_event(f.read()), indent=2))
