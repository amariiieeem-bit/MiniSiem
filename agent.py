import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

from parser import parse_windows_event

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
# bookmark.json lives in C:\mini-siem whatever folder the agent is started from
BOOKMARK_FILE = Path(__file__).resolve().parent.parent / "bookmark.json"
SERVER_URL = "http://127.0.0.1:8000/events"
INTERVAL = 2        # seconds between checks
MAX_BATCH = 500     # max events read per check (avoids a huge first batch)


def decode_output(raw):
    """wevtutil may output UTF-8 or the Windows code page: handle both."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("mbcs", errors="replace")


def query_events(query, extra_args=()):
    """Run wevtutil on the Security log and return a list of <Event> elements."""
    cmd = ["wevtutil", "qe", "Security", f"/q:{query}",
           "/f:xml", "/e:Events", *extra_args]
    result = subprocess.run(cmd, capture_output=True)
    if result.returncode != 0:
        raise RuntimeError(decode_output(result.stderr).strip())
    text = decode_output(result.stdout).strip()
    if not text:
        return []
    return list(ET.fromstring(text))


def record_id(event_element):
    return int(event_element.find("e:System/e:EventRecordID", NS).text)


def latest_record_id():
    """Number of the newest event in the log (used on first run)."""
    events = query_events("*", ["/c:1", "/rd:true"])
    return record_id(events[0]) if events else 0


def load_bookmark():
    if BOOKMARK_FILE.exists():
        try:
            with open(BOOKMARK_FILE) as f:
                return int(json.load(f)["last_id"])
        except (ValueError, KeyError, TypeError):
            print("bookmark.json is damaged, starting from now.")
    return None


def save_bookmark(last_id):
    with open(BOOKMARK_FILE, "w") as f:
        json.dump({"last_id": last_id}, f)


def send_events(events):
    """POST a batch of events to the server. Raises an error if it fails."""
    data = json.dumps(events).encode("utf-8")
    req = urllib.request.Request(
        SERVER_URL, data=data,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        resp.read()


def main():
    # Fail fast with a clear message if the window is not elevated
    try:
        newest = latest_record_id()
    except RuntimeError as err:
        sys.exit(f"Cannot read the Security log (run PowerShell as administrator): {err}")

    last_id = load_bookmark()
    if last_id is None or last_id > newest:
        # First run (or the log was cleared): start from now,
        # or from the beginning with --from-start
        last_id = 0 if "--from-start" in sys.argv else newest
        save_bookmark(last_id)
    print(f"Agent started, bookmark = {last_id}. Ctrl+C to stop.")

    while True:
        try:
            query = (f"*[System[(EventID=4624 or EventID=4625) "
                     f"and EventRecordID>{last_id}]]")
            batch = []
            new_last = last_id
            for ev in query_events(query, [f"/c:{MAX_BATCH}"]):
                new_last = max(new_last, record_id(ev))
                event = parse_windows_event(ET.tostring(ev, encoding="unicode"))
                if event is not None:
                    batch.append(event)

            if batch:
                send_events(batch)  # if this fails, the bookmark does not move
                for event in batch:
                    print(json.dumps(event))
            if new_last != last_id:
                last_id = new_last
                save_bookmark(last_id)
        except urllib.error.HTTPError as err:
            # The server answered but refused the batch (e.g. 422 invalid data)
            body = err.read().decode("utf-8", errors="replace")
            print(f"Server rejected the batch ({err.code}): {body}")
        except OSError as err:
            print(f"Server unreachable, will retry: {err}")
        except (RuntimeError, ET.ParseError) as err:
            print(f"Could not read the Security log, will retry: {err}")
        time.sleep(INTERVAL)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Agent stopped.")
