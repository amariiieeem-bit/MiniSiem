"""Mini-SIEM SOC dashboard (Streamlit).

Run with:  python -m minisiem dashboard
"""
from __future__ import annotations

import html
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

ASSETS = Path(__file__).resolve().parent / "assets"

# ----------------------------------------------------------------- design tokens
# Two palettes; the active one follows the viewer's Streamlit theme (light/dark).
PALETTES = {
    "dark": {
        "bg": "#070B16", "surface": "#0E1526", "border": "#1C2740",
        "text": "#E2E8F0", "muted": "#94A3B8", "primary": "#3B82F6",
        "heading": "#F8FAFC", "strong": "#F1F5F9", "body": "#CBD5E1",
        "critical": "#EF4444", "high": "#F97316", "medium": "#EAB308", "low": "#22C55E",
        "success": "#10B981", "failure": "#EF4444",
        "glass_hi": "rgba(255,255,255,.045)", "glass_lo": "rgba(255,255,255,.012)",
        "glass_border": "rgba(148,163,184,.13)", "card_shadow": "none",
        "glow_a": "rgba(34,211,238,.09)", "glow_b": "rgba(139,92,246,.11)",
        "sidebar_a": "#0B1324", "sidebar_b": "#070C18", "scroll": "#1E2A44",
        "title_a": "#F8FAFC", "title_b": "#DBEAFE", "title_c": "#C4B5FD",
        "eyebrow": "#22D3EE", "link": "#67E8F9", "footer": "#475569",
        "ok_fg": "#6EE7B7", "ko_fg": "#FCA5A5", "info_fg": "#BFDBFE",
        "mark_glow": "rgba(59,130,246,.45)", "tab_active": "#E0F2FE",
    },
    "light": {
        "bg": "#F4F7FB", "surface": "#FFFFFF", "border": "#DCE3EE",
        "text": "#0F172A", "muted": "#64748B", "primary": "#2563EB",
        "heading": "#0F172A", "strong": "#0F172A", "body": "#334155",
        "critical": "#DC2626", "high": "#EA580C", "medium": "#CA8A04", "low": "#16A34A",
        "success": "#059669", "failure": "#DC2626",
        "glass_hi": "rgba(255,255,255,.96)", "glass_lo": "rgba(255,255,255,.88)",
        "glass_border": "rgba(15,23,42,.08)",
        "card_shadow": "0 1px 2px rgba(15,23,42,.05), 0 10px 28px -16px rgba(15,23,42,.18)",
        "glow_a": "rgba(8,145,178,.10)", "glow_b": "rgba(124,58,237,.10)",
        "sidebar_a": "#FFFFFF", "sidebar_b": "#F8FAFD", "scroll": "#CBD5E1",
        "title_a": "#0F172A", "title_b": "#1D4ED8", "title_c": "#6D28D9",
        "eyebrow": "#0891B2", "link": "#0E7490", "footer": "#94A3B8",
        "ok_fg": "#047857", "ko_fg": "#B91C1C", "info_fg": "#1D4ED8",
        "mark_glow": "rgba(37,99,235,.25)", "tab_active": "#1E3A8A",
    },
}
STATUS_COLORS = {
    "dark": {"open": "#F87171", "acknowledged": "#FBBF24", "resolved": "#64748B"},
    "light": {"open": "#DC2626", "acknowledged": "#B45309", "resolved": "#64748B"},
}
EVENT_COLORS = {
    "dark": {"login_success": "#10B981", "login_failure": "#EF4444",
             "account_lockout": "#F97316", "account_created": "#EAB308",
             "account_deleted": "#94A3B8", "group_member_added": "#A855F7",
             "audit_log_cleared": "#EF4444"},
    "light": {"login_success": "#059669", "login_failure": "#DC2626",
              "account_lockout": "#EA580C", "account_created": "#A16207",
              "account_deleted": "#64748B", "group_member_added": "#7C3AED",
              "audit_log_cleared": "#DC2626"},
}
MODE = "dark"
COLORS = PALETTES[MODE]
STATUS_COLOR = STATUS_COLORS[MODE]
EVENT_COLOR = EVENT_COLORS[MODE]


def theme_mode() -> str:
    """'light' or 'dark', from the viewer's Streamlit theme (dark if unknown)."""
    try:
        kind = st.context.theme.type
    except Exception:  # noqa: BLE001 - not available outside a browser session
        kind = None
    return kind if kind in PALETTES else "dark"


def apply_theme(mode: str) -> None:
    global MODE, COLORS, STATUS_COLOR, EVENT_COLOR
    MODE, COLORS = mode, PALETTES[mode]
    STATUS_COLOR, EVENT_COLOR = STATUS_COLORS[mode], EVENT_COLORS[mode]


SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
STATUS_LABEL = {"open": "Open", "acknowledged": "Acknowledged", "resolved": "Resolved"}
RULE_LABEL = {"brute_force": "Brute Force", "password_spray": "Password Spray",
              "success_after_failures": "Success After Failures",
              "locked_account_access": "Locked Account Access",
              "new_source_ip": "New Source IP", "account_lockout": "Account Lockout",
              "account_created": "Account Created",
              "privileged_group_change": "Privileged Group Change",
              "new_account_made_admin": "New Account Made Admin",
              "audit_log_cleared": "Audit Log Cleared"}
EVENT_LABEL = {"login_success": "✓ Logon success", "login_failure": "✕ Logon failed",
               "account_lockout": "⊘ Account locked out", "account_created": "＋ Account created",
               "account_deleted": "－ Account deleted", "group_member_added": "↑ Added to group",
               "audit_log_cleared": "⚠ Audit log cleared"}
LOGON_TYPES = ("login_success", "login_failure")
RANGES = {"Last hour": 3600, "Last 24 hours": 86400, "Last 7 days": 7 * 86400,
          "All time": None}

# Stroke icons (24x24, currentColor) used in the HTML cards
ICONS = {
    "bell": '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/>'
            '<path d="M13.73 21a2 2 0 0 1-3.46 0"/>',
    "octagon": '<path d="M7.86 2h8.28L22 7.86v8.28L16.14 22H7.86L2 16.14V7.86z"/>'
               '<path d="M12 8v4"/><path d="M12 16h.01"/>',
    "triangle": '<path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3'
                'L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
    "user_x": '<path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/>'
              '<circle cx="8.5" cy="7" r="4"/><path d="m18 8 5 5"/><path d="m23 8-5 5"/>',
    "monitor": '<rect x="2" y="3" width="20" height="14" rx="2"/>'
               '<path d="M8 21h8"/><path d="M12 17v4"/>',
    "check": '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><path d="m22 4-10 10.01-3-3"/>',
    # one icon per detection rule
    "key": '<circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/>'
           '<path d="m15.5 7.5 3 3L22 7l-3-3"/>',
    "users": '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/>'
             '<path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
    "unlock": '<rect x="3" y="11" width="18" height="11" rx="2"/>'
              '<path d="M7 11V7a5 5 0 0 1 9.9-1"/>',
    "lock": '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
    "globe": '<circle cx="12" cy="12" r="10"/><path d="M2 12h20"/>'
             '<path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10'
             ' 15.3 15.3 0 0 1 4-10z"/>',
    "user_plus": '<path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/>'
                 '<circle cx="8.5" cy="7" r="4"/><path d="M20 8v6"/><path d="M23 11h-6"/>',
    "shield": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
              '<path d="M12 8v4"/><path d="M12 16h.01"/>',
    "crown": '<path d="m2 6 4 11h12l4-11-6 5-4-7-4 7z"/><path d="M6 21h12"/>',
    "trash": '<path d="M3 6h18"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/>'
             '<path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><path d="M10 11v6"/>'
             '<path d="M14 11v6"/>',
    "radar": '<path d="M19.07 4.93A10 10 0 0 0 6.99 3.34"/><path d="M4 6h.01"/>'
             '<path d="M2.29 9.62A10 10 0 1 0 21.31 8.35"/><path d="M16.24 7.76A6 6 0 1 0 8.23 16.67"/>'
             '<path d="M12 18h.01"/><path d="M17.99 11.66A6 6 0 0 1 15.77 16.67"/>'
             '<circle cx="12" cy="12" r="2"/><path d="m13.41 10.59 5.66-5.66"/>',
}
RULE_ICON = {
    "brute_force": "key", "password_spray": "users", "success_after_failures": "unlock",
    "locked_account_access": "lock", "account_lockout": "lock", "new_source_ip": "globe",
    "account_created": "user_plus", "privileged_group_change": "shield",
    "new_account_made_admin": "crown", "audit_log_cleared": "trash",
}
BRAND_MARK = (ASSETS / "icon.svg").read_text(encoding="utf-8").split("?>")[-1]


def icon(name: str, size: int = 20) -> str:
    return (f'<svg width="{size}" height="{size}" viewBox="0 0 24 24" fill="none" '
            f'stroke="currentColor" stroke-width="2" stroke-linecap="round" '
            f'stroke-linejoin="round">{ICONS[name]}</svg>')


def build_css(c: dict) -> str:
    return f"""
<style>
/* ---------- canvas ---------- */
.stApp {{
  background:
    radial-gradient(1100px 520px at -5% -12%, {c['glow_a']}, transparent 60%),
    radial-gradient(900px 520px at 105% -15%, {c['glow_b']}, transparent 60%),
    {c['bg']};
}}
.block-container {{ padding-top: 2rem; padding-bottom: 3rem; max-width: 1480px; }}
[data-testid="stHeader"] {{ background: transparent; }}
/* the run indicator would blink at every auto-refresh */
[data-testid="stStatusWidget"] {{ display: none; }}
[data-testid="stSidebar"] {{ background: linear-gradient(180deg, {c['sidebar_a']} 0%, {c['sidebar_b']} 100%);
  border-right: 1px solid {c['border']}; }}
[data-testid="stSidebar"] h5 {{ color: {c['muted']}; font-size: .72rem; text-transform: uppercase;
  letter-spacing: .12em; margin-top: .6rem; }}
h1, h2, h3 {{ letter-spacing: -0.015em; }}
::-webkit-scrollbar {{ width: 10px; height: 10px; }}
::-webkit-scrollbar-thumb {{ background: {c['scroll']}; border-radius: 10px; }}

/* ---------- page header ---------- */
.ms-header {{ position: relative; display: flex; align-items: center;
  justify-content: space-between; gap: 1rem; padding: 0 0 1.2rem; margin-bottom: 1.4rem; }}
.ms-header::after {{ content: ""; position: absolute; left: 0; right: 0; bottom: 0; height: 1px;
  background: linear-gradient(90deg, rgba(34,211,238,.55), rgba(59,130,246,.3) 35%,
  rgba(139,92,246,.15) 70%, transparent); }}
.ms-brand {{ display: flex; align-items: center; gap: 1rem; }}
.ms-brand svg {{ width: 52px; height: 52px; flex: none;
  filter: drop-shadow(0 0 16px {c['mark_glow']}); }}
.ms-eyebrow {{ color: {c['eyebrow']}; font-size: .68rem; font-weight: 700; letter-spacing: .2em;
  text-transform: uppercase; }}
.ms-header h1 {{ font-size: 1.65rem; margin: .1rem 0 0; padding: 0; line-height: 1.2;
  background: linear-gradient(90deg, {c['title_a']} 0%, {c['title_b']} 60%, {c['title_c']} 100%);
  -webkit-background-clip: text; background-clip: text; color: transparent; }}
.ms-header p {{ margin: .25rem 0 0; color: {c['muted']}; font-size: .86rem; }}
.ms-pills {{ display: flex; gap: .5rem; flex-wrap: wrap; justify-content: flex-end; }}
.ms-pill {{ display: inline-flex; align-items: center; gap: .5rem; white-space: nowrap;
  padding: .38rem .85rem; border-radius: 999px; font-size: .8rem; font-weight: 600;
  border: 1px solid; backdrop-filter: blur(6px); }}
.ms-pill.ok {{ color: {c['ok_fg']}; background: rgba(16,185,129,.10); border-color: rgba(16,185,129,.35); }}
.ms-pill.ko {{ color: {c['ko_fg']}; background: rgba(239,68,68,.10); border-color: rgba(239,68,68,.35); }}
.ms-pill.info {{ color: {c['info_fg']}; background: rgba(59,130,246,.10); border-color: rgba(59,130,246,.30); }}
.ms-dot {{ width: 8px; height: 8px; border-radius: 50%; background: currentColor;
  animation: ms-pulse 2s infinite; }}
@keyframes ms-pulse {{ 0% {{ box-shadow: 0 0 0 0 rgba(110,231,183,.6); }}
  70% {{ box-shadow: 0 0 0 7px rgba(110,231,183,0); }} 100% {{ box-shadow: 0 0 0 0 rgba(0,0,0,0); }} }}

/* ---------- glass surfaces ---------- */
.ms-kpi, .ms-alert, .ms-detail {{
  background: linear-gradient(160deg, {c['glass_hi']} 0%, {c['glass_lo']} 100%),
              {c['surface']};
  border: 1px solid {c['glass_border']}; box-shadow: {c['card_shadow']}; }}

/* ---------- KPI cards ---------- */
.ms-kpis {{ display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 1rem;
  margin-bottom: 1.6rem; }}
@media (max-width: 1100px) {{ .ms-kpis {{ grid-template-columns: repeat(2, 1fr); }} }}
.ms-kpi {{ position: relative; overflow: hidden; padding: 1.05rem 1.15rem; border-radius: 16px;
  transition: transform .18s ease, border-color .18s ease, box-shadow .18s ease; }}
.ms-kpi::before {{ content: ""; position: absolute; width: 170px; height: 170px;
  right: -60px; top: -80px; border-radius: 50%;
  background: radial-gradient(circle, color-mix(in srgb, var(--accent) 26%, transparent),
  transparent 70%); }}
.ms-kpi::after {{ content: ""; position: absolute; inset: 0 0 auto 0; height: 2px;
  background: linear-gradient(90deg, var(--accent), transparent); }}
.ms-kpi:hover {{ transform: translateY(-2px);
  border-color: color-mix(in srgb, var(--accent) 45%, transparent);
  box-shadow: 0 14px 34px -16px color-mix(in srgb, var(--accent) 70%, transparent); }}
.ms-kpi .top {{ position: relative; display: flex; align-items: center;
  justify-content: space-between; }}
.ms-kpi .label {{ color: {c['muted']}; font-size: .72rem; font-weight: 700;
  text-transform: uppercase; letter-spacing: .09em; }}
.ms-kpi .ico {{ display: grid; place-items: center; width: 36px; height: 36px;
  border-radius: 11px; color: var(--accent);
  background: linear-gradient(135deg, color-mix(in srgb, var(--accent) 30%, transparent),
  color-mix(in srgb, var(--accent) 8%, transparent));
  border: 1px solid color-mix(in srgb, var(--accent) 35%, transparent); }}
.ms-kpi .value {{ position: relative; font-size: 2.15rem; font-weight: 750; color: {c['heading']};
  line-height: 1.1; margin-top: .5rem; font-variant-numeric: tabular-nums; }}
.ms-kpi .sub {{ position: relative; color: {c['muted']}; font-size: .78rem;
  margin-top: .15rem; }}

/* ---------- priority alert cards ---------- */
.ms-section {{ display: flex; align-items: center; gap: .55rem; color: {c['body']};
  font-size: .76rem; font-weight: 800; text-transform: uppercase; letter-spacing: .12em;
  margin: .3rem 0 .8rem; }}
.ms-section svg {{ color: {c['eyebrow']}; }}
.ms-alerts {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(320px, 1fr));
  gap: .9rem; margin-bottom: 1.4rem; }}
.ms-alert {{ position: relative; overflow: hidden; padding: .95rem 1.05rem; border-radius: 14px;
  border-left: 3px solid var(--sev); }}
.ms-alert::before {{ content: ""; position: absolute; inset: 0;
  background: linear-gradient(90deg, color-mix(in srgb, var(--sev) 10%, transparent), transparent 45%);
  pointer-events: none; }}
.ms-alert .head, .ms-detail .head {{ position: relative; display: flex; align-items: center;
  gap: .6rem; margin-bottom: .45rem; }}
.ms-rico {{ display: grid; place-items: center; width: 30px; height: 30px; flex: none;
  border-radius: 9px; color: var(--sev);
  background: color-mix(in srgb, var(--sev) 16%, transparent);
  border: 1px solid color-mix(in srgb, var(--sev) 35%, transparent); }}
.ms-badge {{ font-size: .64rem; font-weight: 800; letter-spacing: .08em; padding: .16rem .5rem;
  border-radius: 6px; color: var(--sev);
  background: color-mix(in srgb, var(--sev) 15%, transparent); }}
.ms-alert .rule, .ms-detail .rule {{ font-weight: 650; color: {c['strong']}; font-size: .93rem; }}
.ms-alert .desc {{ position: relative; color: {c['body']}; font-size: .85rem; line-height: 1.45; }}
.ms-alert .meta {{ position: relative; color: {c['muted']}; font-size: .74rem;
  margin-top: .5rem; font-family: Consolas, 'Cascadia Mono', monospace; }}

/* ---------- widgets ---------- */
[data-testid="stTabs"] [role="tab"] {{ padding: .55rem .95rem; }}
[data-testid="stTabs"] [role="tab"] p {{ font-weight: 650; }}
[data-testid="stTabs"] [role="tab"][aria-selected="true"] p {{ color: {c['tab_active']}; }}
[data-baseweb="tab-highlight"] {{ background: linear-gradient(90deg, #22D3EE, #8B5CF6) !important;
  height: 2px !important; }}
[data-testid="stBaseButton-primary"], [data-testid="stBaseButton-primaryFormSubmit"] {{
  background: linear-gradient(90deg, #2563EB 0%, #6D28D9 100%); border: 0;
  box-shadow: 0 8px 22px -10px rgba(99,102,241,.8); }}
[data-testid="stBaseButton-primary"]:hover, [data-testid="stBaseButton-primaryFormSubmit"]:hover {{
  filter: brightness(1.12); border: 0; }}
[data-testid="stForm"], [data-testid="stVerticalBlockBorderWrapper"] {{
  background: linear-gradient(160deg, {c['glass_hi']}, {c['glass_lo']});
  border-radius: 16px; }}
[data-testid="stDataFrame"] {{ border-radius: 12px; overflow: hidden; }}
.ms-detail {{ position: relative; padding: 1.05rem 1.15rem; border-radius: 14px;
  border-left: 3px solid var(--sev); }}
.ms-detail .desc {{ color: {c['text']}; margin: .2rem 0 .9rem; line-height: 1.5; }}
.ms-grid {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: .7rem 1rem; }}
.ms-grid .k {{ color: {c['muted']}; font-size: .68rem; font-weight: 700;
  text-transform: uppercase; letter-spacing: .08em; }}
.ms-grid .v {{ color: {c['strong']}; font-size: .86rem; font-family: Consolas, monospace;
  overflow-wrap: anywhere; }}
.ms-grid a {{ color: {c['link']}; }}
.ms-note {{ margin-top: .9rem; padding: .65rem .85rem; border-radius: 10px; font-size: .85rem;
  background: rgba(59,130,246,.08); border: 1px solid rgba(59,130,246,.25); color: {c['body']}; }}
.ms-footer {{ display: flex; align-items: center; justify-content: center; gap: .5rem;
  color: {c['footer']}; font-size: .75rem; margin-top: 2.2rem; }}
.ms-footer svg {{ width: 16px; height: 16px; opacity: .7; }}
</style>
"""

st.set_page_config(page_title="Mini-SIEM · SOC Dashboard",
                   page_icon=str(ASSETS / "icon.svg"), layout="wide")
apply_theme(theme_mode())
st.logo(str(ASSETS / ("logo-light.svg" if MODE == "light" else "logo.svg")),
        icon_image=str(ASSETS / "icon.svg"), size="large")


def style_chart(chart: alt.Chart) -> alt.Chart:
    return (chart.configure(background="transparent", font="Segoe UI")
            .configure_view(stroke=None)
            .configure_axis(labelColor=COLORS["muted"], titleColor=COLORS["muted"],
                            gridColor=COLORS["border"], domainColor=COLORS["border"],
                            tickColor=COLORS["border"], labelFontSize=11, titleFontSize=11)
            .configure_legend(labelColor=COLORS["body"], titleColor=COLORS["muted"],
                              symbolType="circle"))


# --------------------------------------------------------------------------- API
class Api:
    def __init__(self, base: str, key: str | None):
        self.base, self.key = base.rstrip("/"), key

    def _request(self, method: str, path: str, params: dict | None = None,
                 body: dict | None = None):
        query = "?" + urllib.parse.urlencode({k: v for k, v in (params or {}).items()
                                              if v is not None and k != "_text"}) \
            if params else ""
        headers = {"Content-Type": "application/json"}
        if self.key:
            headers["X-API-Key"] = self.key
        req = urllib.request.Request(f"{self.base}{path}{query}", method=method,
                                     headers=headers,
                                     data=json.dumps(body).encode() if body else None)
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read()
        return raw.decode("utf-8-sig") if params and params.get("_text") else json.loads(raw)

    def get(self, path: str, **params):
        return self._request("GET", path, params)

    def get_text(self, path: str, **params) -> str:
        return self._request("GET", path, {**params, "_text": True})

    def patch(self, path: str, body: dict):
        return self._request("PATCH", path, body=body)


# ----------------------------------------------------------------------- sidebar
with st.sidebar:
    st.caption(f"SOC console · v{__version__}")
    st.markdown("##### :material/tune: Settings")
    server = st.text_input(":material/dns: Server URL", settings.server_url)
    api_key = st.text_input(":material/key: API key", settings.api_key or "",
                            type="password") or None
    st.markdown("##### :material/filter_alt: View")
    time_range = st.selectbox(":material/schedule: Time range", list(RANGES), index=1)
    refresh = st.select_slider(":material/autorenew: Auto-refresh", [0, 5, 10, 30, 60],
                               value=5, format_func=lambda s: "Off" if s == 0 else f"{s}s")
    show_resolved = st.toggle("Show resolved alerts", value=False)
    st.caption(":material/contrast: Light / dark theme: menu **⋮** (top right) → *Settings*")

api = Api(server, api_key)


def header(online: bool, version: str | None = None):
    status = (f'<span class="ms-pill ok"><span class="ms-dot"></span>Live · v{version}</span>'
              if online else '<span class="ms-pill ko">● Server offline</span>')
    pills = (f'<div class="ms-pills"><span class="ms-pill info">{icon("radar", 14)}'
             f'{html.escape(time_range)}</span>{status}</div>')
    st.markdown(
        f'<div class="ms-header"><div class="ms-brand">{BRAND_MARK}<div>'
        f'<div class="ms-eyebrow">Mini-SIEM · SOC console</div>'
        f'<h1>Security Operations Center</h1>'
        f'<p>Windows security monitoring · updated {utc_now()[11:19]} UTC</p></div></div>'
        f'{pills}</div>', unsafe_allow_html=True)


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
def rule_label(rule: str) -> str:
    return RULE_LABEL.get(rule, rule.replace("_", " ").title())


def pretty_ts(ts) -> str:
    """'2026-11-26T15:56:27Z' -> '2026-11-26 15:56:27'."""
    return str(ts).replace("T", " ").rstrip("Z") if pd.notna(ts) else "—"


def kpi(label: str, value, icon_name: str, accent: str, sub: str = "") -> str:
    return (f'<div class="ms-kpi" style="--accent:{accent}"><div class="top">'
            f'<span class="label">{label}</span><span class="ico">{icon(icon_name, 18)}</span>'
            f'</div><div class="value">{value}</div><div class="sub">{sub}</div></div>')


def kpis(stats: dict, alerts: pd.DataFrame, events: pd.DataFrame):
    fails = int((events["event_type"] == "login_failure").sum()) if not events.empty else 0
    total = len(events)
    open_alerts = alerts[alerts["status"] == "open"] if not alerts.empty else alerts
    count = lambda sev: int((open_alerts["severity"] == sev).sum()) if not open_alerts.empty else 0  # noqa: E731
    crit, high = count("critical"), count("high")
    cards = [
        kpi("Open alerts", stats["alerts_open"], "bell", COLORS["primary"], "awaiting triage"),
        kpi("Critical", crit, "octagon", COLORS["critical"],
            "possible compromise" if crit else "none open"),
        kpi("High", high, "triangle", COLORS["high"], "active attacks" if high else "none open"),
        kpi("Failed logons", fails, "user_x", "#A855F7",
            f"{fails / total:.0%} of {total} logons" if total else "no logons"),
        kpi("Hosts monitored", stats["hosts"], "monitor", "#06B6D4",
            f"{stats['events_total']} events stored"),
    ]
    st.markdown(f'<div class="ms-kpis">{"".join(cards)}</div>', unsafe_allow_html=True)


def priority_alerts(alerts: pd.DataFrame):
    if alerts.empty:
        return
    urgent = alerts[(alerts["status"] == "open") & alerts["severity"].isin(["critical", "high"])]
    if urgent.empty:
        return
    urgent = (urgent.assign(_r=urgent["severity"].map(SEVERITY_RANK))
              .sort_values(["_r", "last_seen"], ascending=[True, False]).head(3))
    cards = []
    for a in urgent.itertuples():
        e = lambda v: html.escape(str(v)) if pd.notna(v) else "—"  # noqa: E731
        target = e(a.src_ip) if pd.notna(a.src_ip) else e(a.user)
        cards.append(
            f'<div class="ms-alert" style="--sev:{COLORS[a.severity]}"><div class="head">'
            f'<span class="ms-rico">{icon(RULE_ICON.get(a.rule, "triangle"), 16)}</span>'
            f'<span class="rule">{e(rule_label(a.rule))}</span>'
            f'<span class="ms-badge" style="margin-left:auto">{a.severity.upper()}</span></div>'
            f'<div class="desc">{e(a.description)}</div>'
            f'<div class="meta">{e(a.host)} · {target} · {a.count} events · {e(a.mitre)}'
            f' · {e(a.last_seen)[11:19]}</div></div>')
    st.markdown(f'<div class="ms-section">{icon("radar", 15)} Needs attention</div>'
                f'<div class="ms-alerts">{"".join(cards)}</div>', unsafe_allow_html=True)


def alerts_view(alerts: pd.DataFrame):
    if alerts.empty:
        st.success("No alerts in this time range: everything looks normal.",
                   icon=":material/verified_user:")
        return
    left, right = st.columns([4, 1], vertical_alignment="center")
    left.caption(f"{len(alerts)} alert(s), most severe first")
    try:
        right.download_button(
            "Export CSV", api.get_text("/api/v1/alerts/export.csv"),
            file_name=f"minisiem-alerts-{utc_now()[:10]}.csv", mime="text/csv",
            icon=":material/download:", width="stretch")
    except (OSError, ValueError):
        right.caption("Export unavailable")
    view = alerts.copy()
    view["_rank"] = view["severity"].map(SEVERITY_RANK)
    view = view.sort_values(["_rank", "last_seen"], ascending=[True, False])
    view["mitre"] = view["mitre"].map(
        lambda m: f"https://attack.mitre.org/techniques/{m.replace('.', '/')}/"
        if isinstance(m, str) else None)
    sev_raw, status_raw = view["severity"].copy(), view["status"].copy()
    view["severity"] = view["severity"].str.upper()
    view["status"] = view["status"].map(STATUS_LABEL)
    view["rule"] = view["rule"].map(rule_label)
    view["first_seen"] = view["first_seen"].map(pretty_ts)
    view["last_seen"] = view["last_seen"].map(pretty_ts)
    cols = ["id", "severity", "status", "rule", "mitre", "host", "src_ip", "user",
            "count", "first_seen", "last_seen", "assignee", "description"]
    view = view[cols].reset_index(drop=True)
    view[["src_ip", "user", "assignee"]] = view[["src_ip", "user", "assignee"]].fillna("—")
    sev_raw, status_raw = sev_raw.reset_index(drop=True), status_raw.reset_index(drop=True)

    styled = (view.style
              .apply(lambda s: [f"color: {COLORS[v]}; font-weight: 700" for v in sev_raw],
                     subset=["severity"])
              .apply(lambda s: [f"color: {STATUS_COLOR[v]}; font-weight: 600"
                                for v in status_raw], subset=["status"])
              .format(na_rep="—"))
    st.dataframe(
        styled, width="stretch", hide_index=True,
        column_config={
            "id": st.column_config.NumberColumn("ID", width="small", format="#%d"),
            "severity": st.column_config.TextColumn("Severity", width="small"),
            "status": st.column_config.TextColumn("Status", width="small"),
            "rule": st.column_config.TextColumn("Detection"),
            "mitre": st.column_config.LinkColumn(
                "MITRE", display_text=r"techniques/([^/]+(?:/\d+)?)/$", width="small"),
            "host": "Host", "src_ip": "Source IP", "user": "User",
            "count": st.column_config.NumberColumn("Events", width="small"),
            "first_seen": "First seen", "last_seen": "Last seen", "assignee": "Assignee",
            "description": st.column_config.TextColumn("Description", width="large"),
        },
    )
    investigate(alerts)


def investigate(alerts: pd.DataFrame):
    """Alert details, the events behind it, and the triage form."""
    st.markdown(f'<div class="ms-section">{icon("check", 15)} Investigate &amp; triage</div>',
                unsafe_allow_html=True)
    ordered = (alerts.assign(_r=alerts["severity"].map(SEVERITY_RANK))
               .sort_values(["_r", "last_seen"], ascending=[True, False]))
    labels = {int(r.id): f"#{r.id} · {r.severity.upper()} · {rule_label(r.rule)} · {r.host}"
                         f" · {r.src_ip if pd.notna(r.src_ip) else r.user}"
              for r in ordered.itertuples()}
    alert_id = st.selectbox("Alert", list(labels), format_func=labels.get,
                            key="investigate_alert", label_visibility="collapsed")
    a = alerts[alerts["id"] == alert_id].iloc[0]
    e = lambda v: html.escape(str(v)) if pd.notna(v) and v != "" else "—"  # noqa: E731
    mitre = e(a["mitre"])
    mitre_link = (f'<a href="https://attack.mitre.org/techniques/{mitre.replace(".", "/")}/"'
                  f' target="_blank">{mitre}</a>' if pd.notna(a["mitre"]) else "—")
    fields = [("Host", e(a["host"])), ("Source IP", e(a["src_ip"])), ("User", e(a["user"])),
              ("MITRE", mitre_link), ("First seen", e(pretty_ts(a["first_seen"]))),
              ("Last seen", e(pretty_ts(a["last_seen"]))), ("Events", e(a["count"])),
              ("Status / owner", f'{STATUS_LABEL[a["status"]]} · {e(a.get("assignee"))}')]
    grid = "".join(f'<div><div class="k">{k}</div><div class="v">{v}</div></div>'
                   for k, v in fields)
    note = (f'<div class="ms-note"><b>Note</b> · {e(a.get("note"))}</div>'
            if pd.notna(a.get("note")) and a.get("note") else "")

    left, right = st.columns([2, 1], gap="medium")
    with left:
        st.markdown(
            f'<div class="ms-detail" style="--sev:{COLORS[a["severity"]]}"><div class="head">'
            f'<span class="ms-rico">{icon(RULE_ICON.get(a["rule"], "triangle"), 16)}</span>'
            f'<span class="rule">{e(rule_label(a["rule"]))}</span>'
            f'<span class="ms-badge" style="margin-left:auto">{a["severity"].upper()}</span>'
            f'</div>'
            f'<div class="desc">{e(a["description"])}</div><div class="ms-grid">{grid}</div>'
            f'{note}</div>', unsafe_allow_html=True)
        try:
            evidence = pd.DataFrame(api.get(f"/api/v1/alerts/{alert_id}/events"))
        except (OSError, ValueError) as err:
            st.error(f"Cannot load the alert's events: {err}")
            evidence = pd.DataFrame()
        if not evidence.empty:
            st.caption(f"Evidence · {len(evidence)} event(s) behind this alert")
            st.dataframe(events_table(evidence), width="stretch", hide_index=True,
                         height=min(36 * (len(evidence) + 1) + 4, 300),
                         column_config=EVENT_COLUMNS_CONFIG)

    with right, st.form(f"triage_{alert_id}", border=True):
        st.markdown("**:material/assignment_turned_in: Triage**")
        statuses = ["open", "acknowledged", "resolved"]
        new_status = st.selectbox("Status", statuses, index=statuses.index(a["status"]),
                                  format_func=STATUS_LABEL.get)
        assignee = st.text_input("Assignee", a.get("assignee") or "",
                                 placeholder="e.g. analyst1")
        note_text = st.text_area("Analyst note", a.get("note") or "", height=110,
                                 placeholder="Actions taken, conclusion...")
        if st.form_submit_button("Save", type="primary", icon=":material/check:",
                                 width="stretch"):
            try:
                api.patch(f"/api/v1/alerts/{alert_id}",
                          {"status": new_status, "assignee": assignee.strip() or None,
                           "note": note_text.strip() or None})
                st.toast(f"Alert #{alert_id} saved · {STATUS_LABEL[new_status]}",
                         icon=":material/check_circle:")
            except (OSError, ValueError) as err:
                st.error(f"Update failed: {err}")


def activity_view(all_events: pd.DataFrame):
    if all_events.empty:
        st.info("No events in this time range.", icon=":material/info:")
        return
    changes = all_events[~all_events["event_type"].isin(LOGON_TYPES)]
    if not changes.empty:
        with st.container(border=True):
            st.markdown(f"**:material/manage_accounts: Account &amp; audit changes** "
                        f"<span style='color:{COLORS['muted']}'>· {len(changes)}</span>",
                        unsafe_allow_html=True)
            st.dataframe(events_table(changes.sort_values("timestamp", ascending=False)),
                         width="stretch", hide_index=True,
                         height=min(36 * (len(changes) + 1) + 4, 250),
                         column_config=EVENT_COLUMNS_CONFIG)
    events = all_events[all_events["event_type"].isin(LOGON_TYPES)]
    if events.empty:
        return
    span = events["timestamp"].max() - events["timestamp"].min()
    freq = "1min" if span <= pd.Timedelta(hours=3) else (
        "15min" if span <= pd.Timedelta(days=2) else "1h")
    per_bucket = (events.groupby([pd.Grouper(key="timestamp", freq=freq), "event_type"])
                  .size().rename("count").reset_index())
    per_bucket["event_type"] = per_bucket["event_type"].map(
        {"login_failure": "Failed", "login_success": "Successful"})
    with st.container(border=True):
        st.markdown(f"**:material/bar_chart: Logons over time** "
                    f"<span style='color:{COLORS['muted']}'>· per {freq.replace('min', ' min')}"
                    f"</span>", unsafe_allow_html=True)
        st.altair_chart(style_chart(
            alt.Chart(per_bucket).mark_bar(
                cornerRadiusTopLeft=3, cornerRadiusTopRight=3,
                size=max(4, min(36, 900 // max(per_bucket["timestamp"].nunique(), 1))))
            .encode(
                x=alt.X("timestamp:T", title="Time (UTC)", scale=alt.Scale(type="utc", padding=28),
                        axis=alt.Axis(format="%H:%M", labelAngle=0)),
                y=alt.Y("count:Q", title="Logons", stack=True),
                color=alt.Color("event_type:N", title=None,
                                scale=alt.Scale(domain=["Failed", "Successful"],
                                                range=[COLORS["failure"], COLORS["success"]]),
                                legend=alt.Legend(orient="top", direction="horizontal")),
                tooltip=[alt.Tooltip("utcyearmonthdatehoursminutes(timestamp):T",
                                     title="Time (UTC)"),
                         alt.Tooltip("event_type:N", title="Type"),
                         alt.Tooltip("count:Q", title="Logons")],
            ).properties(height=260)), width="stretch", theme=None)

    fails = events[events["event_type"] == "login_failure"]
    if fails.empty:
        return

    def top(column: str, title: str, color: str, material: str):
        data = (fails[column].fillna("(none)").value_counts().head(8)
                .rename_axis(column).reset_index(name="failures"))
        with st.container(border=True):
            st.markdown(f"**:material/{material}: {title}**")
            st.altair_chart(style_chart(
                alt.Chart(data).mark_bar(color=color, cornerRadiusEnd=4, height=16).encode(
                    x=alt.X("failures:Q", title=None, axis=alt.Axis(tickMinStep=1)),
                    y=alt.Y(f"{column}:N", sort="-x", title=None),
                    tooltip=[alt.Tooltip(column, title=title),
                             alt.Tooltip("failures", title="Failures")],
                ).properties(height=210)), width="stretch", theme=None)

    c1, c2, c3 = st.columns(3)
    with c1:
        top("src_ip", "Top source IPs", COLORS["critical"], "public")
    with c2:
        top("user", "Most targeted accounts", COLORS["high"], "person_search")
    with c3:
        top("reason", "Failure reasons", "#A855F7", "report")


EVENT_COLUMNS_CONFIG = {
    "timestamp": st.column_config.TextColumn("Time (UTC)"),
    "host": "Host", "event_type": "Event", "user": "User", "src_ip": "Source IP",
    "subject_user": "Actor", "target": "Target", "reason": "Failure reason",
    "logon_type": st.column_config.NumberColumn("Logon type", width="small"),
    "raw_id": st.column_config.NumberColumn("Event ID", width="small", format="%d"),
}


def events_table(events: pd.DataFrame, drop_empty: bool = True):
    """Readable, colour-coded view of an events DataFrame (any event type).
    Columns with no value at all (e.g. logon type for account events) are hidden."""
    view = events.copy()
    for col in EVENT_COLUMNS_CONFIG:
        if col not in view:
            view[col] = None
    keep = [c for c in EVENT_COLUMNS_CONFIG
            if not drop_empty or c in ("timestamp", "host", "event_type") or view[c].notna().any()]
    view = view[keep].reset_index(drop=True)
    view["timestamp"] = view["timestamp"].map(
        lambda t: t.strftime("%Y-%m-%d %H:%M:%S") if hasattr(t, "strftime") else pretty_ts(t))
    kinds = view["event_type"].copy()
    view["event_type"] = view["event_type"].map(lambda k: EVENT_LABEL.get(k, k))
    text_cols = [c for c in ("host", "user", "src_ip", "subject_user", "target", "reason")
                 if c in view]
    view[text_cols] = view[text_cols].astype(object).where(view[text_cols].notna(), "—")
    return view.style.apply(
        lambda s: [f"color: {EVENT_COLOR.get(k, COLORS['text'])}; font-weight: 600"
                   for k in kinds], subset=["event_type"])


def events_view(events: pd.DataFrame):
    if events.empty:
        st.info("No events in this time range.", icon=":material/info:")
        return
    c1, c2, c3 = st.columns(3)
    kind = c1.multiselect(":material/category: Type", sorted(events["event_type"].unique()),
                          format_func=lambda k: EVENT_LABEL.get(k, k))
    hosts = c2.multiselect(":material/computer: Host", sorted(events["host"].dropna().unique()))
    search = c3.text_input(":material/search: Search user / IP", "")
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
    st.dataframe(events_table(view.sort_values("timestamp", ascending=False)),
                 width="stretch", hide_index=True, column_config=EVENT_COLUMNS_CONFIG)


def rules_view():
    try:
        rules = pd.DataFrame(api.get("/api/v1/rules"))
    except (OSError, ValueError) as err:
        st.error(str(err))
        return
    sev = rules["severity"].reset_index(drop=True)
    rules["severity"] = rules["severity"].str.upper()
    rules["name"] = rules["name"].map(rule_label)
    styled = rules.style.apply(
        lambda s: [f"color: {COLORS[v]}; font-weight: 700" for v in sev], subset=["severity"])
    st.dataframe(styled, width="stretch", hide_index=True, column_config={
        "name": "Rule", "severity": "Severity", "mitre": "MITRE ATT&CK",
        "summary": st.column_config.TextColumn("What it detects", width="large")})


@st.fragment(run_every=refresh or None)
def live():
    apply_theme(theme_mode())
    st.markdown(build_css(COLORS), unsafe_allow_html=True)
    try:
        health = api.get("/health")
    except urllib.error.HTTPError as err:
        header(False)
        st.error(f"Server error {err.code}", icon=":material/error:")
        return
    except (OSError, ValueError) as err:
        header(False)
        st.error(f"Cannot reach the server at {server}: {err}", icon=":material/cloud_off:")
        return
    header(True, health["version"])

    try:
        stats, alerts, events = load_data()
    except urllib.error.HTTPError as err:
        msg = "invalid or missing API key" if err.code == 401 else err.reason
        st.error(f"Server refused the request ({err.code}): {msg}", icon=":material/lock:")
        return
    except (OSError, ValueError) as err:
        st.error(f"Cannot load data: {err}", icon=":material/error:")
        return

    kpis(stats, alerts, events)
    priority_alerts(alerts)
    tab_alerts, tab_activity, tab_events, tab_rules = st.tabs([
        f":material/notifications_active: Alerts ({len(alerts)})",
        ":material/monitoring: Activity",
        f":material/receipt_long: Events ({len(events)})",
        ":material/policy: Detection rules",
    ])
    with tab_alerts:
        alerts_view(alerts)
    with tab_activity:
        activity_view(events)
    with tab_events:
        events_view(events)
    with tab_rules:
        rules_view()
    st.markdown(f'<div class="ms-footer">{BRAND_MARK}<span>Mini-SIEM v{__version__} · '
                f'detections mapped to MITRE ATT&amp;CK</span></div>', unsafe_allow_html=True)


live()
