"""
dashboard/charts.py
=====================
Plotly chart builders for the dashboard. Every function takes plain
pandas DataFrames (built by app.py from the database/queue snapshots) and
returns a ready-to-render Plotly figure, keeping app.py focused on layout.
"""

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

from dashboard.theme import (
    COLOR_BLUE, COLOR_GREEN, COLOR_PANEL, COLOR_PURPLE, COLOR_RED,
    COLOR_TEXT, PLOTLY_TEMPLATE, SEVERITY_COLORS,
)


def _apply_layout(fig: go.Figure, title: str = "", height: int = 320) -> go.Figure:
    fig.update_layout(
        template=PLOTLY_TEMPLATE,
        title=title,
        paper_bgcolor=COLOR_PANEL,
        plot_bgcolor=COLOR_PANEL,
        font=dict(color=COLOR_TEXT, size=12),
        margin=dict(l=30, r=20, t=40 if title else 10, b=30),
        height=height,
        legend=dict(orientation="h", yanchor="bottom", y=-0.25),
    )
    return fig


def risk_gauge(risk_score: float) -> go.Figure:
    """A speedometer-style gauge showing the current/most-recent risk score."""
    color = COLOR_GREEN if risk_score < 40 else "#f5c518" if risk_score < 65 else "#ff9f1c" if risk_score < 85 else COLOR_RED
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=risk_score,
            number={"suffix": " / 100", "font": {"size": 34}},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": COLOR_TEXT},
                "bar": {"color": color},
                "bgcolor": COLOR_PANEL,
                "steps": [
                    {"range": [0, 40], "color": "#123a24"},
                    {"range": [40, 65], "color": "#3a3312"},
                    {"range": [65, 85], "color": "#3a2612"},
                    {"range": [85, 100], "color": "#3a1414"},
                ],
            },
        )
    )
    return _apply_layout(fig, height=260)


def attack_type_pie(threats_df: pd.DataFrame) -> go.Figure:
    if threats_df.empty:
        fig = go.Figure()
        fig.add_annotation(text="No threats detected yet", showarrow=False, font=dict(color=COLOR_TEXT))
        return _apply_layout(fig, "Attack Types")
    counts = threats_df["attack_type"].value_counts().reset_index()
    counts.columns = ["attack_type", "count"]
    fig = px.pie(counts, names="attack_type", values="count", hole=0.45,
                 color_discrete_sequence=[COLOR_RED, COLOR_PURPLE, "#ff9f1c", COLOR_BLUE, COLOR_GREEN])
    return _apply_layout(fig, "Attack Types")


def severity_bar(threats_df: pd.DataFrame) -> go.Figure:
    if threats_df.empty:
        fig = go.Figure()
        fig.add_annotation(text="No threats detected yet", showarrow=False, font=dict(color=COLOR_TEXT))
        return _apply_layout(fig, "Severity Breakdown")
    order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    counts = threats_df["severity"].value_counts().reindex(order).fillna(0).reset_index()
    counts.columns = ["severity", "count"]
    fig = px.bar(counts, x="severity", y="count", color="severity",
                 color_discrete_map=SEVERITY_COLORS, category_orders={"severity": order})
    fig.update_layout(showlegend=False)
    return _apply_layout(fig, "Severity Breakdown")


def threat_timeline(threats_df: pd.DataFrame) -> go.Figure:
    if threats_df.empty:
        fig = go.Figure()
        fig.add_annotation(text="No threats detected yet", showarrow=False, font=dict(color=COLOR_TEXT))
        return _apply_layout(fig, "Threat Timeline")
    df = threats_df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.sort_values("timestamp")
    df["bucket"] = df["timestamp"].dt.floor("min")
    grouped = df.groupby(["bucket", "severity"]).size().reset_index(name="count")
    fig = px.line(grouped, x="bucket", y="count", color="severity", markers=True,
                  color_discrete_map=SEVERITY_COLORS)
    return _apply_layout(fig, "Threats Over Time", height=340)


def traffic_volume_area(logs_df: pd.DataFrame) -> go.Figure:
    if logs_df.empty:
        fig = go.Figure()
        fig.add_annotation(text="No traffic yet", showarrow=False, font=dict(color=COLOR_TEXT))
        return _apply_layout(fig, "Traffic Volume")
    df = logs_df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.sort_values("timestamp")
    df["bucket"] = df["timestamp"].dt.floor("min")
    grouped = df.groupby("bucket").size().reset_index(name="count")
    fig = px.area(grouped, x="bucket", y="count", color_discrete_sequence=[COLOR_GREEN])
    return _apply_layout(fig, "Traffic Volume (logs/min)", height=280)


def response_latency_box(mitigations_df: pd.DataFrame) -> go.Figure:
    if mitigations_df.empty:
        fig = go.Figure()
        fig.add_annotation(text="No mitigations yet", showarrow=False, font=dict(color=COLOR_TEXT))
        return _apply_layout(fig, "Mitigation Response Latency (ms)")
    fig = px.box(mitigations_df, y="latency_ms", points="all", color_discrete_sequence=[COLOR_BLUE])
    return _apply_layout(fig, "Mitigation Response Latency (ms)")


def ai_engine_split(threats_df: pd.DataFrame) -> go.Figure:
    if threats_df.empty or "ai_engine" not in threats_df.columns:
        fig = go.Figure()
        fig.add_annotation(text="No AI verdicts yet", showarrow=False, font=dict(color=COLOR_TEXT))
        return _apply_layout(fig, "Tier-2 AI Engine Usage")
    counts = threats_df["ai_engine"].fillna("unknown").value_counts().reset_index()
    counts.columns = ["engine", "count"]
    fig = px.bar(counts, x="engine", y="count", color="engine",
                 color_discrete_sequence=[COLOR_PURPLE, COLOR_BLUE, COLOR_GREEN, "#ff9f1c"])
    fig.update_layout(showlegend=False)
    return _apply_layout(fig, "Tier-2 AI Engine Usage")
