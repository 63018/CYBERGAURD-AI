"""
dashboard/components.py
=========================
Small, reusable Streamlit UI building blocks (metric rows, threat cards,
status pills) shared across multiple dashboard pages.
"""

import pandas as pd
import streamlit as st

from dashboard.theme import COLOR_GREEN, COLOR_MUTED, COLOR_RED, severity_badge_html


def render_header(app_name: str, tagline: str) -> None:
    st.markdown(
        f"""
        <div style="display:flex; align-items:center; gap:14px; margin-bottom:6px;">
            <div style="font-size:2.1rem;">🛡️</div>
            <div>
                <div style="font-size:1.7rem; font-weight:800; color:{COLOR_GREEN};">{app_name}</div>
                <div style="color:{COLOR_MUTED}; font-size:0.95rem;">{tagline}</div>
            </div>
        </div>
        <div class="cg-divider"></div>
        """,
        unsafe_allow_html=True,
    )


def render_metric_row(metrics: list[tuple[str, str, str | None]]) -> None:
    """metrics: list of (label, value, delta_or_None)"""
    cols = st.columns(len(metrics))
    for col, (label, value, delta) in zip(cols, metrics):
        with col:
            st.metric(label, value, delta)


def render_live_status(is_running: bool, queue_depth: int) -> None:
    dot_color = COLOR_GREEN if is_running else COLOR_RED
    status_text = "MONITORING ACTIVE" if is_running else "MONITORING STOPPED"
    st.markdown(
        f"""
        <div class="cg-card" style="display:flex; align-items:center; justify-content:space-between;">
            <div style="display:flex; align-items:center; gap:10px;">
                <div class="cg-pulse" style="width:12px; height:12px; border-radius:50%;
                     background-color:{dot_color};"></div>
                <span style="font-weight:700; letter-spacing:0.04em;">{status_text}</span>
            </div>
            <div style="color:{COLOR_MUTED};">Queue depth: <b>{queue_depth}</b></div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_threat_card(threat: dict) -> None:
    badge = severity_badge_html(threat.get("severity", "LOW"))
    st.markdown(
        f"""
        <div class="cg-card">
            <div style="display:flex; justify-content:space-between; align-items:center;">
                <div style="font-weight:700; font-size:1.05rem;">{threat.get("attack_type", "Unknown")}</div>
                {badge}
            </div>
            <div style="color:{COLOR_MUTED}; font-size:0.85rem; margin-top:4px;">
                {threat.get("timestamp", "")} &middot; user: <b>{threat.get("username", "-")}</b>
                &middot; ip: <b>{threat.get("ip_address", "-")}</b>
            </div>
            <div style="margin-top:8px;">{threat.get("reason", "")}</div>
            <div style="margin-top:8px; color:{COLOR_MUTED}; font-size:0.85rem;">
                Confidence: <b>{float(threat.get("confidence", 0)) * 100:.0f}%</b>
                &middot; Mitigation: <b>{threat.get("mitigation_action", "-")}</b>
                &middot; Engine: <b>{threat.get("ai_engine", "-")}</b>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_empty_state(message: str) -> None:
    st.markdown(
        f'<div class="cg-card" style="text-align:center; color:{COLOR_MUTED};">{message}</div>',
        unsafe_allow_html=True,
    )


def render_live_log_stream(logs_df: pd.DataFrame, max_rows: int = 12) -> None:
    if logs_df.empty:
        render_empty_state("Waiting for traffic...")
        return
    recent = logs_df.tail(max_rows).iloc[::-1]
    rows_html = ""
    for _, row in recent.iterrows():
        risk = row.get("risk_score")
        risk_val = float(risk) if pd.notna(risk) else 0.0
        color = COLOR_GREEN if risk_val < 55 else COLOR_RED
        rows_html += (
            f'<div style="display:flex; gap:14px; padding:5px 0; border-bottom:1px solid #22303f; '
            f'font-family:monospace; font-size:0.82rem;">'
            f'<span style="color:{COLOR_MUTED}; min-width:150px;">{row.get("timestamp", "")}</span>'
            f'<span style="min-width:90px;">{row.get("username", "")}</span>'
            f'<span style="min-width:120px;">{row.get("ip_address", "")}</span>'
            f'<span style="min-width:130px;">{row.get("request_type", "")}</span>'
            f'<span style="color:{color}; font-weight:700;">{risk_val:.1f}</span>'
            f"</div>"
        )
    st.markdown(f'<div class="cg-card">{rows_html}</div>', unsafe_allow_html=True)
