import json
import urllib.request

import pandas as pd
import streamlit as st

API = "http://127.0.0.1:8000"
ICONS = {"critical": "\U0001F534 critical", "high": "\U0001F7E0 high",
         "medium": "\U0001F7E1 medium", "low": "\U0001F7E2 low"}

st.set_page_config(page_title="Mini-SIEM", layout="wide")
st.title("\U0001F6E1️ Mini-SIEM Dashboard")


def fetch(path):
    with urllib.request.urlopen(f"{API}{path}", timeout=5) as resp:
        return json.load(resp)


@st.fragment(run_every=5)   # refreshes itself every 5 seconds
def dashboard():
    try:
        alerts = pd.DataFrame(fetch("/alerts?limit=200"))
        events = pd.DataFrame(fetch("/events?limit=1000"))
    except (OSError, ValueError) as err:
        st.error(f"Cannot reach the server at {API}: {err}")
        return

    # ---- key numbers ----
    n_fail = int((events["event_type"] == "login_failure").sum()) if len(events) else 0
    n_crit = int((alerts["severity"] == "critical").sum()) if len(alerts) else 0
    n_high = int((alerts["severity"] == "high").sum()) if len(alerts) else 0
    n_hosts = int(events["host"].nunique()) if len(events) else 0

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Failed logins", n_fail)
    c2.metric("Critical alerts", n_crit)
    c3.metric("High alerts", n_high)
    c4.metric("Machines seen", n_hosts)

    # ---- alerts ----
    st.subheader("Alerts")
    if alerts.empty:
        st.success("No alerts: everything looks normal.")
    else:
        view = alerts.copy()
        view["severity"] = view["severity"].map(lambda s: ICONS.get(s, s))
        st.dataframe(
            view[["severity", "rule", "host", "src_ip", "count",
                  "first_seen", "last_seen", "description"]],
            width="stretch", hide_index=True,
        )

    if events.empty:
        st.info("No events yet.")
        return

    # ---- activity over time ----
    events["timestamp"] = pd.to_datetime(events["timestamp"], utc=True, errors="coerce")
    events = events.dropna(subset=["timestamp"])
    st.subheader("Logins per minute")
    per_min = (
        events.groupby([pd.Grouper(key="timestamp", freq="1min"), "event_type"])
        .size().unstack(fill_value=0)
    )
    st.bar_chart(per_min)

    # ---- top attackers and targeted accounts ----
    fails = events[events["event_type"] == "login_failure"]
    left, right = st.columns(2)
    with left:
        st.subheader("Top source IPs (failures)")
        if not fails.empty:
            st.bar_chart(fails["src_ip"].fillna("unknown").value_counts().head(10))
    with right:
        st.subheader("Most targeted accounts")
        if not fails.empty:
            st.bar_chart(fails["user"].fillna("unknown").value_counts().head(10))

    # ---- latest events ----
    st.subheader("Latest events")
    st.dataframe(
        events.sort_values("timestamp", ascending=False).head(20)[
            ["timestamp", "host", "event_type", "user", "src_ip",
             "logon_type", "reason"]],
        width="stretch", hide_index=True,
    )


dashboard()
