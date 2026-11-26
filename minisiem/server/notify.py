"""Alert notifications through an incoming webhook (Slack, Discord, Mattermost, Teams
workflows, or any service that accepts a JSON POST).

Notifications are sent from a background thread so a slow or unreachable webhook
never delays event ingestion.
"""
from __future__ import annotations

import json
import logging
import threading
import urllib.request

from minisiem import __version__
from minisiem.config import Settings
from minisiem.server.detection import SEVERITY_ORDER

log = logging.getLogger(__name__)

SEVERITY_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}


def should_notify(alert: dict, cfg: Settings) -> bool:
    if not cfg.webhook_url:
        return False
    minimum = SEVERITY_ORDER.get(cfg.webhook_min_severity, SEVERITY_ORDER["high"])
    return SEVERITY_ORDER[alert["severity"]] >= minimum


def build_payload(alert: dict) -> dict:
    text = (f"{SEVERITY_EMOJI.get(alert['severity'], '')} *Mini-SIEM "
            f"{alert['severity'].upper()}* · {alert['rule']} (MITRE {alert['mitre']})\n"
            f"{alert['description']}\n"
            f"Host: {alert['host']} · IP: {alert.get('src_ip') or '-'} · "
            f"User: {alert.get('user') or '-'} · Alert #{alert['id']}")
    # "text" is read by Slack/Mattermost/Teams, "content" by Discord; the rest is
    # structured data for custom integrations.
    return {"text": text, "content": text.replace("*", "**"),
            "username": "Mini-SIEM", "alert": alert, "source": f"minisiem/{__version__}"}


def _post(url: str, payload: dict) -> None:
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"), method="POST",
        headers={"Content-Type": "application/json",
                 "User-Agent": f"minisiem/{__version__}"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()
        log.info("Webhook notified for alert #%s", payload["alert"]["id"])
    except OSError as err:
        log.warning("Webhook notification failed for alert #%s: %s",
                    payload["alert"]["id"], err)


def notify_alerts(alerts: list[dict], cfg: Settings) -> None:
    """Send one notification per alert at or above the configured severity."""
    for alert in alerts:
        if should_notify(alert, cfg):
            threading.Thread(target=_post, args=(cfg.webhook_url, build_payload(alert)),
                             daemon=True, name=f"webhook-{alert['id']}").start()
