"""
dashboard/theme.py
====================
Centralized dark cybersecurity theme: color palette, CSS injection, and
Plotly template so every chart/table/card in the dashboard looks consistent.
"""

import streamlit as st

# ---------------------------------------------------------------------------
# Color palette
# ---------------------------------------------------------------------------
COLOR_BG = "#0b0f14"
COLOR_PANEL = "#111823"
COLOR_PANEL_ALT = "#161f2c"
COLOR_BORDER = "#22303f"
COLOR_TEXT = "#e6edf3"
COLOR_MUTED = "#8b98a5"

COLOR_GREEN = "#25d366"     # normal / healthy
COLOR_YELLOW = "#f5c518"    # medium severity
COLOR_ORANGE = "#ff9f1c"    # high severity
COLOR_RED = "#ff4d4f"       # critical / attack
COLOR_BLUE = "#4da3ff"      # informational / accents
COLOR_PURPLE = "#a78bfa"    # AI / Gemini accents

SEVERITY_COLORS = {
    "LOW": COLOR_GREEN,
    "MEDIUM": COLOR_YELLOW,
    "HIGH": COLOR_ORANGE,
    "CRITICAL": COLOR_RED,
}

PLOTLY_TEMPLATE = "plotly_dark"


def inject_global_css() -> None:
    """Inject the dark cybersecurity theme CSS once per page render."""
    st.markdown(
        f"""
        <style>
        .stApp {{
            background-color: {COLOR_BG};
            color: {COLOR_TEXT};
        }}
        section[data-testid="stSidebar"] {{
            background-color: {COLOR_PANEL};
            border-right: 1px solid {COLOR_BORDER};
        }}
        h1, h2, h3, h4 {{
            font-family: 'Segoe UI', 'Helvetica Neue', sans-serif;
            letter-spacing: 0.02em;
        }}
        div[data-testid="stMetric"] {{
            background-color: {COLOR_PANEL};
            border: 1px solid {COLOR_BORDER};
            border-radius: 10px;
            padding: 14px 16px;
        }}
        div[data-testid="stMetricValue"] {{
            font-size: 1.7rem;
        }}
        .cg-card {{
            background-color: {COLOR_PANEL};
            border: 1px solid {COLOR_BORDER};
            border-radius: 12px;
            padding: 16px 18px;
            margin-bottom: 12px;
        }}
        .cg-badge {{
            display: inline-block;
            padding: 2px 10px;
            border-radius: 999px;
            font-size: 0.75rem;
            font-weight: 700;
            letter-spacing: 0.03em;
        }}
        .cg-pulse {{
            animation: cg-pulse-anim 1.6s infinite;
        }}
        @keyframes cg-pulse-anim {{
            0% {{ opacity: 1; }}
            50% {{ opacity: 0.55; }}
            100% {{ opacity: 1; }}
        }}
        .cg-divider {{
            border-top: 1px solid {COLOR_BORDER};
            margin: 10px 0 16px 0;
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )


def severity_badge_html(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity, COLOR_MUTED)
    return (
        f'<span class="cg-badge" style="background-color:{color}22; '
        f'color:{color}; border:1px solid {color}66;">{severity}</span>'
    )
