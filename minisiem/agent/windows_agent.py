"""Windows collection agent.

Reads logon events (4624/4625) from the Security log with ``wevtutil``,
normalizes them and ships them to the Mini-SIEM server in batches.
A bookmark file remembers the last record sent, so nothing is lost or sent
twice across restarts or while the server is down.

Must run in an elevated (administrator) shell.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

from minisiem import __version__
from minisiem.agent.parser import NS, SUPPORTED_EVENT_IDS, parse_windows_event
from minisiem.config import DATA_DIR, settings

log = logging.getLogger("minisiem.agent")

MAX_BACKOFF = 60  # seconds


class Bookmark:
    """Persist the last EventRecordID sent, written atomically."""

    def __init__(self, path: Path):
        self.path = path

    def load(self) -> int | None:
        if not self.path.exists():
            return None
        try:
            return int(json.loads(self.path.read_text())["last_id"])
        except (ValueError, KeyError, TypeError, OSError):
            log.warning("Bookmark %s is damaged, starting from now", self.path)
            return None

    def save(self, last_id: int) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"last_id": last_id}))
        os.replace(tmp, self.path)


def _decode(raw: bytes) -> str:
    """wevtutil may output UTF-8 or the console (OEM) code page: handle both."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("oem" if sys.platform == "win32" else "latin-1", errors="replace")


def query_events(query: str, extra_args=()) -> list[ET.Element]:
    """Run wevtutil on the Security log and return the <Event> elements."""
    cmd = ["wevtutil", "qe", "Security", f"/q:{query}", "/f:xml", "/e:Events", *extra_args]
    result = subprocess.run(cmd, capture_output=True, timeout=30)
    if result.returncode != 0:
        raise RuntimeError(_decode(result.stderr).strip())
    text = _decode(result.stdout).strip()
    return list(ET.fromstring(text)) if text else []


def record_id(event: ET.Element) -> int:
    return int(event.find("e:System/e:EventRecordID", NS).text)


def latest_record_id() -> int:
    events = query_events("*", ["/c:1", "/rd:true"])
    return record_id(events[0]) if events else 0


class Shipper:
    """Send batches of events to the server."""

    def __init__(self, server_url: str, api_key: str | None, timeout: float = 10):
        self.url = f"{server_url}/api/v1/events"
        self.headers = {"Content-Type": "application/json",
                        "User-Agent": f"minisiem-agent/{__version__}"}
        if api_key:
            self.headers["X-API-Key"] = api_key
        self.timeout = timeout

    def send(self, events: list[dict]) -> dict:
        req = urllib.request.Request(self.url, data=json.dumps(events).encode("utf-8"),
                                     headers=self.headers, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read() or b"{}")


def collect_once(last_id: int, max_batch: int) -> tuple[list[dict], int]:
    """Read new events after `last_id`. Returns (normalized events, new last id)."""
    ids = " or ".join(f"EventID={i}" for i in SUPPORTED_EVENT_IDS)
    query = f"*[System[({ids}) and EventRecordID>{last_id}]]"
    batch, new_last = [], last_id
    for element in query_events(query, [f"/c:{max_batch}"]):
        new_last = max(new_last, record_id(element))
        event = parse_windows_event(element)
        if event is not None:
            batch.append(event)
    return batch, new_last


def run(args: argparse.Namespace) -> int:
    if sys.platform != "win32":
        log.error("The Windows agent only runs on Windows")
        return 2
    try:
        newest = latest_record_id()
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as err:
        log.error("Cannot read the Security log (run the shell as administrator): %s", err)
        return 1

    bookmark = Bookmark(Path(args.bookmark))
    last_id = bookmark.load()
    if last_id is None or last_id > newest:
        # First run, or the log was cleared: start from now (or from the beginning)
        last_id = 0 if args.from_start else newest
        bookmark.save(last_id)

    shipper = Shipper(args.server, args.api_key)
    log.info("Agent v%s started: server=%s bookmark=%d (Ctrl+C to stop)",
             __version__, args.server, last_id)

    backoff = args.interval
    while True:
        try:
            batch, new_last = collect_once(last_id, args.max_batch)
            if batch:
                result = shipper.send(batch)  # on failure the bookmark does not move
                log.info("Sent %d event(s); alerts touched: %s",
                         len(batch), result.get("alerts_triggered", []))
            if new_last != last_id:
                last_id = new_last
                bookmark.save(last_id)
            backoff = args.interval
        except urllib.error.HTTPError as err:
            body = err.read().decode("utf-8", errors="replace")
            log.error("Server rejected the batch (%d): %s", err.code, body)
            if err.code in (401, 403):
                log.error("Check MINISIEM_API_KEY / --api-key")
            backoff = min(backoff * 2, MAX_BACKOFF)
        except (OSError, urllib.error.URLError) as err:
            log.warning("Server unreachable, retrying in %ss: %s", backoff, err)
            backoff = min(backoff * 2, MAX_BACKOFF)
        except (RuntimeError, ET.ParseError, subprocess.TimeoutExpired) as err:
            log.warning("Could not read the Security log, will retry: %s", err)

        if args.once:
            return 0
        time.sleep(backoff)


def build_parser(parser: argparse.ArgumentParser | None = None) -> argparse.ArgumentParser:
    p = parser or argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--server", default=settings.server_url,
                   help="server base URL (env MINISIEM_SERVER_URL)")
    p.add_argument("--api-key", default=settings.api_key,
                   help="API key (env MINISIEM_API_KEY)")
    p.add_argument("--interval", type=float, default=2.0,
                   help="seconds between checks (default: 2)")
    p.add_argument("--max-batch", type=int, default=500,
                   help="maximum events read per check (default: 500)")
    p.add_argument("--bookmark", default=str(DATA_DIR / "bookmark.json"),
                   help="file storing the last record sent")
    p.add_argument("--from-start", action="store_true",
                   help="on first run, send the whole existing log")
    p.add_argument("--once", action="store_true", help="collect a single time and exit")
    return p


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=settings.log_level,
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except KeyboardInterrupt:
        log.info("Agent stopped")
        return 0


if __name__ == "__main__":
    sys.exit(main())
