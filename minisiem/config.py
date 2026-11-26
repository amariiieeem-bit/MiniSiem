"""Central configuration, read from environment variables (or a .env file).

Every value has a sensible default so the project runs out of the box.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"


def _load_dotenv(path: Path) -> None:
    """Minimal .env loader: KEY=VALUE lines, existing env vars win."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv(PROJECT_ROOT / ".env")


def _int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError as err:
        raise ValueError(f"Environment variable {name} must be an integer, got {raw!r}") from err


@dataclass(frozen=True)
class Settings:
    # --- server ---
    db_path: Path
    api_key: str | None
    host: str
    port: int
    log_level: str
    max_batch_size: int
    # --- detection ---
    window_seconds: int
    fail_threshold: int
    spray_user_threshold: int
    alert_gap_seconds: int
    allowlist_ips: tuple[str, ...]
    # --- operations ---
    retention_days: int
    webhook_url: str | None
    webhook_min_severity: str
    # --- clients (agent / dashboard / simulator) ---
    server_url: str

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            db_path=Path(os.getenv("MINISIEM_DB_PATH", str(DATA_DIR / "siem.db"))),
            api_key=os.getenv("MINISIEM_API_KEY") or None,
            host=os.getenv("MINISIEM_HOST", "127.0.0.1"),
            port=_int("MINISIEM_PORT", 8000),
            log_level=os.getenv("MINISIEM_LOG_LEVEL", "INFO").upper(),
            max_batch_size=_int("MINISIEM_MAX_BATCH", 5000),
            window_seconds=_int("MINISIEM_WINDOW_SECONDS", 60),
            fail_threshold=_int("MINISIEM_FAIL_THRESHOLD", 5),
            spray_user_threshold=_int("MINISIEM_SPRAY_USER_THRESHOLD", 4),
            alert_gap_seconds=_int("MINISIEM_ALERT_GAP_SECONDS", 300),
            allowlist_ips=tuple(ip.strip() for ip in
                                os.getenv("MINISIEM_ALLOWLIST_IPS", "").split(",") if ip.strip()),
            retention_days=_int("MINISIEM_RETENTION_DAYS", 90),
            webhook_url=os.getenv("MINISIEM_WEBHOOK_URL") or None,
            webhook_min_severity=os.getenv("MINISIEM_WEBHOOK_MIN_SEVERITY", "high").lower(),
            server_url=os.getenv("MINISIEM_SERVER_URL", "http://127.0.0.1:8000").rstrip("/"),
        )


settings = Settings.from_env()
