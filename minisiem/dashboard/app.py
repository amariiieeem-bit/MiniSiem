"""Mini-SIEM SOC dashboard (Streamlit).

Run with:  python -m minisiem dashboard
"""
from __future__ import annotations

import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

# `streamlit run` only puts this file's folder on sys.path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import altair as alt  # noqa: E402
import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from minisiem import __version__  # noqa: E402
from minisiem.config import settings  # noqa: E402
from minisiem.timeutil import shift, utc_now  # noqa: E402

SEVERITY_ICON = {"critical": "🔴 Critical", "high": "🟠 High",
                 "medium": "🟡 Medium", "low": "🟢 Low"}
STATUS_ICON = {"open": "● Open", "acknowledged": "◐ Acknowledged", "resolved": "○ Resolved"}
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
EVENT_COLORS = alt.Scale(domain=["login_failure", "login_success"],
                         range=["#d64545", "#2f9e66"])
RANGES = {"Last hour": 3600, "Last 24 hours": 86400, "Last 7 days": 7 * 86400,
          "All time": None}

st.set_page_config(page_title="Mini-SIEM", page_icon="🛡️", layout="wide")


# --------------------------------------------------------------------------- API
class Api:
    def __init__(self, base: str, key: str | None):
        self.base, self.key = base.rstrip("/"), key

    def _request(self, method: str, path: str, params: dict | None = None,
                 body: dict | None = None):
        query = "?" + urllib.parse.urlencode({k: v for k, v in (params or {}).items()
                                              if v is not None}) if params else ""
        headers = {"Content-Type": "application/json"}
        if self.key:
            headers["X-API-Key"] = self.key
        req = urllib.request.Request(f"{self.base}{path}{query}", method=method,
                                     headers=headers,
                                     data=json.dumps(body).encode() if body else None)
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.load(resp)

    def get(self, path: str, **params):
        return self._request("GET", path, params)

    def patch(self, path: str, body: dict):
        return self._request("PATCH", path, body=body)


# ----------------------------------------------------------------------- sidebar
with st.sidebar:
    st.markdown(f"### 🛡️ Mini-SIEM `v{__version__}`")
    server = st.text_input("Server URL", settings.server_url)
    api_key = st.text_input("API key", settings.api_key or "", type="password") or None
    time_range = st.selectbox("Time range", list(RANGES), index=1)
    refresh = st.select_slider("Auto-refresh", [0, 5, 10, 30, 60], value=5,
                               format_func=lambda s: "Off" if s == 0 else f"{s}s")
    show_resolved = st.toggle("Show resolved alerts", value=False)

api = Api(server, api_key)


def section_header():
    left, right = st.columns([3, 1])
    left.title("Security Operations Dashboard")
    try:
        health = api.get("/health")
        right.success(f"Server online · v{health['version']}", icon="✅")
        return True
    except urllib.error.HTTPError as err:
        right.error(f"Server error {err.code}")
    except (OSError, ValueError) as err:
        right.error("Server offline", icon="⛔")
        st.error(f"Cannot reach the server at {server}: {err}")
    return False


def load_data():
    since = shift(utc_now(), -RANGES[time_range]) if RANGES[time_range] else None
    stats = api.get("/api/v1/stats")
    alerts = pd.DataFrame(api.get("/api/v1/alerts", limit=1000))
    events = pd.DataFrame(api.get("/api/v1/events", limit=10000, since=since))
    if not alerts.empty:
        if since:
            alerts = alerts[alerts["last_seen"] >= since]
        if not show_resolved:
            alerts = alerts[alerts["status"] != "resolved"]
    if not events.empty:
        events["timestamp"] = pd.to_datetime(events["timestamp"], utc=True, errors="coerce")
        events = events.dropna(subset=["timestamp"])
    return stats, alerts, events


# ------------------------------------------------------------------------ views
def kpis(stats: dict, alerts: pd.DataFrame, events: pd.DataFrame):
    fails = int((events["event_type"] == "login_failure").sum()) if not events.empty else 0
    total = len(events)
    open_alerts = alerts[alerts["status"] == "open"] if not alerts.empty else alerts
    crit = int((open_alerts["severity"] == "critical").sum()) if not open_alerts.empty else 0
    high = int((open_alerts["severity"] == "high").sum()) if not open_alerts.empty else 0
    c = st.columns(5)
    c[0].metric("Open alerts", stats["alerts_open"])
    c[1].metric("Critical (open)", crit)
    c[2].metric("High (open)", high)
    c[3].metric("Failed logons", fails,
                help=f"{fails / total:.0%} of logons in range" if total else None)
    c[4].metric("Hosts monitored", stats["hosts"])


def alerts_view(alerts: pd.DataFrame):
    if alerts.empty:
        st.success("No alerts in this time range: everything looks normal.", icon="✅")
        return
    view = alerts.copy()
    view["_rank"] = view["severity"].map(SEVERITY_RANK)
    view = view.sort_values(["_rank", "last_seen"], ascending=[True, False])
    view["severity"] = view["severity"].map(SEVERITY_ICON)
    view["status"] = view["status"].map(STATUS_ICON)
    view["mitre"] = view["mitre"].map(
        lambda m: f"https://attack.mitre.org/techniques/{m.replace('.', '/')}/"
        if isinstance(m, str) else None)
    st.dataframe(
        view[["id", "severity", "status", "rule", "mitre", "host", "src_ip", "user",
              "count", "first_seen", "last_seen", "description"]],
        width="stretch", hide_index=True,
        column_config={
            "id": st.column_config.NumberColumn("ID", width="small"),
            "mitre": st.column_config.LinkColumn(
                "MITRE", display_text=r"techniques/([^/]+(?:/\d+)?)/$", width="small"),
            "count": st.column_config.NumberColumn("Events", width="small"),
            "description": st.column_config.TextColumn("Description", width="large"),
        },
    )

    with st.form("triage", border=True):
        st.markdown("**Triage**")
        c1, c2, c3 = st.columns([3, 2, 1], vertical_alignment="bottom")
        labels = {int(r.id): f"#{r.id} · {r.rule} · {r.host} · {r.src_ip or r.user or ''}"
                  for r in alerts.itertuples()}
        alert_id = c1.selectbox("Alert", list(labels), format_func=labels.get)
        new_status = c2.selectbox("New status", ["acknowledged", "resolved", "open"])
        if c3.form_submit_button("Apply", type="primary", width="stretch"):
            try:
                api.patch(f"/api/v1/alerts/{alert_id}", {"status": new_status})
                st.toast(f"Alert #{alert_id} → {new_status}", icon="✅")
            except (OSError, ValueError) as err:
                st.error(f"Update failed: {err}")


def activity_view(events: pd.DataFrame):
    if events.empty:
        st.info("No events in this time range.")
        return
    span = events["timestamp"].max() - events["timestamp"].min()
    freq = "1min" if span <= pd.Timedelta(hours=3) else (
        "15min" if span <= pd.Timedelta(days=2) else "1h")
    per_bucket = (events.groupby([pd.Grouper(key="timestamp", freq=freq), "event_type"])
                  .size().rename("count").reset_index())
    st.markdown(f"**Logons over time** (per {freq.replace('min', ' min')})")
    st.altair_chart(
        alt.Chart(per_bucket).mark_bar().encode(
            x=alt.X("timestamp:T", title=None),
            y=alt.Y("count:Q", title="Logons", stack=True),
            color=alt.Color("event_type:N", scale=EVENT_COLORS, title=None,
                            legend=alt.Legend(orient="top")),
            tooltip=["timestamp:T", "event_type:N", "count:Q"],
        ).properties(height=260),
        width="stretch",
    )

    fails = events[events["event_type"] == "login_failure"]
    if fails.empty:
        return

    def top(column: str, title: str):
        data = (fails[column].fillna("(none)").value_counts().head(10)
                .rename_axis(column).reset_index(name="failures"))
        st.markdown(f"**{title}**")
        st.altair_chart(
            alt.Chart(data).mark_bar(color="#d64545").encode(
                x=alt.X("failures:Q", title="Failures"),
                y=alt.Y(f"{column}:N", sort="-x", title=None),
                tooltip=[column, "failures"],
            ).properties(height=220),
            width="stretch",
        )

    c1, c2, c3 = st.columns(3)
    with c1:
        top("src_ip", "Top source IPs")
    with c2:
        top("user", "Most targeted accounts")
    with c3:
        top("reason", "Failure reasons")


def events_view(events: pd.DataFrame):
    if events.empty:
        st.info("No events in this time range.")
        return
    c1, c2, c3 = st.columns(3)
    kind = c1.multiselect("Type", sorted(events["event_type"].unique()))
    hosts = c2.multiselect("Host", sorted(events["host"].dropna().unique()))
    search = c3.text_input("Search user / IP", "")
    view = events
    if kind:
        view = view[view["event_type"].isin(kind)]
    if hosts:
        view = view[view["host"].isin(hosts)]
    if search:
        s = search.lower()
        view = view[view["user"].fillna("").str.lower().str.contains(s, regex=False)
                    | view["src_ip"].fillna("").str.contains(s, regex=False)]
    st.caption(f"{len(view)} event(s)")
    st.dataframe(
        view.sort_values("timestamp", ascending=False)[
            ["timestamp", "host", "event_type", "user", "src_ip", "logon_type",
             "reason", "raw_id"]],
        width="stretch", hide_index=True,
        column_config={"timestamp": st.column_config.DatetimeColumn(
            "Time (UTC)", format="YYYY-MM-DD HH:mm:ss")},
    )


def rules_view():
    try:
        st.dataframe(pd.DataFrame(api.get("/api/v1/rules")), width="stretch",
                     hide_index=True)
    except (OSError, ValueError) as err:
        st.error(str(err))


@st.fragment(run_every=refresh or None)
def live():
    if not section_header():
        return
    try:
        stats, alerts, events = load_data()
    except urllib.error.HTTPError as err:
        msg = "invalid or missing API key" if err.code == 401 else err.reason
        st.error(f"Server refused the request ({err.code}): {msg}")
        return
    except (OSError, ValueError) as err:
        st.error(f"Cannot load data: {err}")
        return

    kpis(stats, alerts, events)
    tab_alerts, tab_activity, tab_events, tab_rules = st.tabs(
        [f"🚨 Alerts ({len(alerts)})", "📈 Activity", f"📜 Events ({len(events)})",
         "🧩 Detection rules"])
    with tab_alerts:
        alerts_view(alerts)
    with tab_activity:
        activity_view(events)
    with tab_events:
        events_view(events)
    with tab_rules:
        rules_view()


live()
