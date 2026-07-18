"""
dashboard/app.py
==================
The CyberGuard AI Streamlit dashboard: a multi-page, dark-themed SOC-style
interface for visualizing live traffic, detected threats, mitigations, and
system health.

Threading model note: Streamlit re-executes this script on every user
interaction, but the underlying Python *process* persists for the life of
the server. We use a module-level singleton (`_RUNTIME`) guarded by a lock
so the background traffic generator and AI monitor threads are started
exactly once per process, no matter how many times Streamlit reruns this
script or how many browser tabs connect.

Run with:  streamlit run dashboard/app.py
"""

import sys
import threading
import time
from pathlib import Path

# Ensure the project root is importable when Streamlit launches this file
# directly (streamlit run dashboard/app.py) rather than as a package.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd
import streamlit as st

import config
from agent.ai_pipeline import run_monitor_loop
from agent.anomaly_detector import detector
from backend import thief_simulator
from backend.database import fetch_all, init_db
from backend.logger import get_logger
from backend.queue_manager import get_recent_logs, get_recent_threats, get_stats, queue_depth
from backend.traffic_generator import generate_baseline_batch, run_traffic_generator_loop
from dashboard import charts, tables
from dashboard.components import (
    render_empty_state, render_header, render_live_log_stream,
    render_live_status, render_metric_row, render_threat_card,
)
from dashboard.theme import inject_global_css
from reports.report_generator import generate_csv_report, generate_full_incident_report, generate_json_report

logger = get_logger("dashboard.app")

st.set_page_config(
    page_title="CyberGuard AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# ---------------------------------------------------------------------------
# Process-wide singleton runtime: DB + trained model + background threads.
# ---------------------------------------------------------------------------
class _Runtime:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.started = False
        self.stop_event = threading.Event()
        self.threads: list[threading.Thread] = []

    def start(self) -> None:
        with self.lock:
            if self.started:
                return
            init_db()

            if not detector.is_trained:
                baseline = generate_baseline_batch(config.BASELINE_TRAINING_SAMPLES)
                detector.train(baseline)

            traffic_thread = threading.Thread(
                target=run_traffic_generator_loop, args=(self.stop_event,),
                name="TrafficGeneratorThread", daemon=True,
            )
            monitor_thread = threading.Thread(
                target=run_monitor_loop, args=(self.stop_event,),
                name="AIMonitorThread", daemon=True,
            )
            traffic_thread.start()
            monitor_thread.start()
            self.threads = [traffic_thread, monitor_thread]
            self.started = True
            logger.info("Background runtime started: traffic generator + AI monitor threads.")

    def is_alive(self) -> bool:
        return self.started and any(t.is_alive() for t in self.threads)


@st.cache_resource
def get_runtime() -> _Runtime:
    """st.cache_resource guarantees this object is created exactly once per process."""
    runtime = _Runtime()
    runtime.start()
    return runtime


runtime = get_runtime()

inject_global_css()
render_header(config.APP_NAME, config.APP_TAGLINE)

# ---------------------------------------------------------------------------
# Sidebar navigation
# ---------------------------------------------------------------------------
PAGES = [
    "Overview", "Live Monitor", "Threat Map", "Incident History",
    "Blocked IPs", "Analytics", "Attack Simulator", "System Health",
]

with st.sidebar:
    st.markdown("### 🛡️ CyberGuard AI")
    page = st.radio("Navigation", PAGES, label_visibility="collapsed")
    st.markdown("---")
    auto_refresh = st.checkbox("Auto-refresh", value=True)
    refresh_seconds = st.slider("Refresh interval (s)", 1, 10, int(config.DASHBOARD_REFRESH_SECONDS))
    st.markdown("---")
    st.caption(f"Escalation threshold: {config.RISK_ESCALATION_THRESHOLD}/100")
    st.caption("Gemini: " + ("configured" if config.GEMINI_API_KEY and not config.FORCE_LOCAL_AI else "local fallback"))


# ---------------------------------------------------------------------------
# Shared data snapshots for this render pass
# ---------------------------------------------------------------------------
recent_logs_df = tables.logs_to_df(get_recent_logs())
recent_threats_df = tables.threats_to_df(get_recent_threats())
db_logs_df = tables.logs_to_df(fetch_all("logs", limit=1000))
db_threats_df = tables.threats_to_df(fetch_all("threats", limit=1000))
db_mitigations_df = tables.mitigations_to_df(fetch_all("mitigations", limit=1000))
db_blocked_df = tables.blocked_ips_to_df(fetch_all("blocked_ips", limit=1000))
stats = get_stats()


# ---------------------------------------------------------------------------
# Page: Overview
# ---------------------------------------------------------------------------
def page_overview() -> None:
    render_live_status(runtime.is_alive(), queue_depth())
    st.write("")

    render_metric_row([
        ("Logs Processed", f"{stats['logs_processed']:,}", None),
        ("Threats Detected", f"{stats['threats_detected']:,}", None),
        ("Mitigations Applied", f"{stats['mitigations_applied']:,}", None),
        ("IPs Blocked", f"{len(db_blocked_df):,}", None),
    ])
    st.write("")

    latest_risk = float(recent_logs_df["risk_score"].dropna().iloc[-1]) if not recent_logs_df.empty and recent_logs_df["risk_score"].notna().any() else 0.0

    col_a, col_b = st.columns([1, 2])
    with col_a:
        st.plotly_chart(charts.risk_gauge(latest_risk), use_container_width=True)
    with col_b:
        st.plotly_chart(charts.traffic_volume_area(db_logs_df), use_container_width=True)

    col_c, col_d = st.columns(2)
    with col_c:
        st.plotly_chart(charts.severity_bar(db_threats_df), use_container_width=True)
    with col_d:
        st.plotly_chart(charts.attack_type_pie(db_threats_df), use_container_width=True)

    st.subheader("Most Recent Threats")
    if recent_threats_df.empty:
        render_empty_state("No threats detected yet. Try the Attack Simulator page.")
    else:
        for threat in get_recent_threats()[-5:][::-1]:
            render_threat_card(threat)


# ---------------------------------------------------------------------------
# Page: Live Monitor
# ---------------------------------------------------------------------------
def page_live_monitor() -> None:
    render_live_status(runtime.is_alive(), queue_depth())
    st.write("")
    st.subheader("Live Log Stream")
    render_live_log_stream(recent_logs_df, max_rows=15)

    st.subheader("Live Threat Feed")
    threats = get_recent_threats()[-8:][::-1]
    if not threats:
        render_empty_state("No threats yet - the pipeline is actively watching traffic.")
    else:
        for threat in threats:
            render_threat_card(threat)


# ---------------------------------------------------------------------------
# Page: Threat Map (simulated geo view based on IP octets, for visual impact)
# ---------------------------------------------------------------------------
def page_threat_map() -> None:
    st.subheader("Threat Origin Map (Simulated Geo-IP)")
    if db_threats_df.empty:
        render_empty_state("No threats yet to plot.")
        return

    import hashlib

    def ip_to_latlon(ip: str) -> tuple[float, float]:
        digest = hashlib.md5(ip.encode()).hexdigest()
        lat = (int(digest[:8], 16) % 18000) / 100 - 90
        lon = (int(digest[8:16], 16) % 36000) / 100 - 180
        return lat, lon

    plot_df = db_threats_df.copy()
    coords = plot_df["ip_address"].fillna("0.0.0.0").apply(ip_to_latlon)
    plot_df["lat"] = coords.apply(lambda c: c[0])
    plot_df["lon"] = coords.apply(lambda c: c[1])

    import plotly.express as px
    from dashboard.theme import PLOTLY_TEMPLATE, SEVERITY_COLORS

    fig = px.scatter_geo(
        plot_df, lat="lat", lon="lon", color="severity", hover_name="attack_type",
        hover_data=["ip_address", "username", "mitigation_action"],
        color_discrete_map=SEVERITY_COLORS, template=PLOTLY_TEMPLATE,
    )
    fig.update_layout(height=560, margin=dict(l=0, r=0, t=10, b=0))
    fig.update_geos(bgcolor="#111823", showcountries=True, countrycolor="#22303f",
                     showland=True, landcolor="#182432", showocean=True, oceancolor="#0b0f14")
    st.plotly_chart(fig, use_container_width=True)
    st.caption("Note: coordinates are deterministically derived from IP hashes for visualization purposes only "
               "(this is a simulated environment with no real network telemetry).")


# ---------------------------------------------------------------------------
# Page: Incident History
# ---------------------------------------------------------------------------
def page_incident_history() -> None:
    st.subheader("Incident History")
    severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    selected = st.multiselect("Filter by severity", severities, default=severities)
    filtered = db_threats_df[db_threats_df["severity"].isin(selected)] if not db_threats_df.empty else db_threats_df
    st.dataframe(filtered, use_container_width=True, height=420)

    st.subheader("Mitigation Log")
    st.dataframe(db_mitigations_df, use_container_width=True, height=300)


# ---------------------------------------------------------------------------
# Page: Blocked IPs
# ---------------------------------------------------------------------------
def page_blocked_ips() -> None:
    st.subheader("Blocked IP Addresses")
    render_metric_row([("Total Blocked", f"{len(db_blocked_df):,}", None)])
    st.dataframe(db_blocked_df, use_container_width=True, height=450)


# ---------------------------------------------------------------------------
# Page: Analytics
# ---------------------------------------------------------------------------
def page_analytics() -> None:
    st.subheader("Analytics")
    col1, col2 = st.columns(2)
    with col1:
        st.plotly_chart(charts.threat_timeline(db_threats_df), use_container_width=True)
    with col2:
        st.plotly_chart(charts.ai_engine_split(db_threats_df), use_container_width=True)

    st.plotly_chart(charts.response_latency_box(db_mitigations_df), use_container_width=True)

    st.subheader("Export Reports")
    col_a, col_b, col_c = st.columns(3)
    if col_a.button("Generate CSV Report (Threats)"):
        path = generate_csv_report("threats")
        st.success(f"CSV report written to {path}")
    if col_b.button("Generate JSON Report (Threats)"):
        path = generate_json_report("threats")
        st.success(f"JSON report written to {path}")
    if col_c.button("Generate Consolidated Summary"):
        summary = generate_full_incident_report()
        st.success(f"Summary written to {summary['report_path']}")
        st.json(summary)


# ---------------------------------------------------------------------------
# Page: Attack Simulator (web-based alternative to the CLI menu in main.py)
# ---------------------------------------------------------------------------
def page_attack_simulator() -> None:
    st.subheader("Live Attack Simulator")
    st.caption(
        "Trigger a realistic attack pattern below. Events flow through the exact same "
        "Isolation Forest -> AI -> Mitigation pipeline as the CLI simulator in main.py."
    )
    col1, col2, col3, col4 = st.columns(4)
    if col1.button("🔓 Brute Force Attack", use_container_width=True):
        threading.Thread(target=thief_simulator.simulate_brute_force, daemon=True).start()
        st.toast("Brute force burst launched", icon="🔓")
    if col2.button("📤 Data Exfiltration", use_container_width=True):
        threading.Thread(target=thief_simulator.simulate_data_exfiltration, daemon=True).start()
        st.toast("Exfiltration event injected", icon="📤")
    if col3.button("🕵️ Insider Threat", use_container_width=True):
        threading.Thread(target=thief_simulator.simulate_insider_threat, daemon=True).start()
        st.toast("Insider threat event injected", icon="🕵️")
    if col4.button("📡 Malware Beacon", use_container_width=True):
        threading.Thread(target=thief_simulator.simulate_malware_beacon, daemon=True).start()
        st.toast("Beacon pattern launched", icon="📡")

    st.info("Switch to **Live Monitor** to watch detection happen in real time (allow a few seconds "
            "for the queue to process and, if configured, for Gemini to respond).")


# ---------------------------------------------------------------------------
# Page: System Health
# ---------------------------------------------------------------------------
def page_system_health() -> None:
    st.subheader("System Health")
    render_metric_row([
        ("Traffic Thread", "ALIVE" if runtime.is_alive() else "DOWN", None),
        ("Queue Depth", str(queue_depth()), None),
        ("Model Trained", "YES" if detector.is_trained else "NO", None),
    ])
    st.write("")
    render_metric_row([
        ("Gemini Calls", f"{stats['gemini_calls']:,}", None),
        ("Gemini Failures", f"{stats['gemini_failures']:,}", None),
        ("Local AI Calls", f"{stats['local_ai_calls']:,}", None),
    ])

    st.subheader("Recent Log File Tail")
    try:
        with open(config.LOG_FILE_PATH, "r", encoding="utf-8", errors="ignore") as handle:
            lines = handle.readlines()[-40:]
        st.code("".join(lines) or "Log file is empty.", language="log")
    except FileNotFoundError:
        st.info("Log file has not been created yet.")


# ---------------------------------------------------------------------------
# Router
# ---------------------------------------------------------------------------
PAGE_ROUTER = {
    "Overview": page_overview,
    "Live Monitor": page_live_monitor,
    "Threat Map": page_threat_map,
    "Incident History": page_incident_history,
    "Blocked IPs": page_blocked_ips,
    "Analytics": page_analytics,
    "Attack Simulator": page_attack_simulator,
    "System Health": page_system_health,
}

PAGE_ROUTER[page]()

if auto_refresh:
    time.sleep(refresh_seconds)
    st.rerun()
