"""Timestamps are stored as ISO-8601 UTC strings: they sort correctly as text."""
from datetime import datetime, timedelta, timezone

TS_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def parse_ts(text: str) -> datetime:
    return datetime.strptime(text, TS_FORMAT).replace(tzinfo=timezone.utc)


def fmt_ts(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime(TS_FORMAT)


def utc_now() -> str:
    return fmt_ts(datetime.now(timezone.utc))


def shift(text: str, seconds: int) -> str:
    """Return the timestamp `text` moved by `seconds` (negative = earlier)."""
    return fmt_ts(parse_ts(text) + timedelta(seconds=seconds))
