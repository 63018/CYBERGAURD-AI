"""
dashboard/tables.py
=====================
Formatting helpers that turn raw database rows into presentation-ready
pandas DataFrames for st.dataframe() calls in app.py.
"""

import pandas as pd


def logs_to_df(logs: list[dict]) -> pd.DataFrame:
    if not logs:
        return pd.DataFrame(columns=["timestamp", "username", "ip_address", "request_type",
                                      "bytes_transferred", "entropy", "risk_score", "is_anomaly", "source"])
    df = pd.DataFrame(logs)
    preferred = ["timestamp", "username", "ip_address", "request_type",
                 "bytes_transferred", "entropy", "risk_score", "is_anomaly", "source"]
    cols = [c for c in preferred if c in df.columns] + [c for c in df.columns if c not in preferred]
    return df[cols]


def threats_to_df(threats: list[dict]) -> pd.DataFrame:
    if not threats:
        return pd.DataFrame(columns=["timestamp", "attack_type", "severity", "confidence",
                                      "username", "ip_address", "mitigation_action", "ai_engine", "reason"])
    df = pd.DataFrame(threats)
    preferred = ["timestamp", "attack_type", "severity", "confidence", "username",
                 "ip_address", "mitigation_action", "ai_engine", "reason"]
    cols = [c for c in preferred if c in df.columns] + [c for c in df.columns if c not in preferred]
    return df[cols]


def mitigations_to_df(mitigations: list[dict]) -> pd.DataFrame:
    if not mitigations:
        return pd.DataFrame(columns=["timestamp", "action", "target", "status", "latency_ms"])
    df = pd.DataFrame(mitigations)
    preferred = ["timestamp", "action", "target", "status", "latency_ms"]
    cols = [c for c in preferred if c in df.columns] + [c for c in df.columns if c not in preferred]
    return df[cols]


def blocked_ips_to_df(blocked_ips: list[dict]) -> pd.DataFrame:
    if not blocked_ips:
        return pd.DataFrame(columns=["ip_address", "reason", "blocked_at"])
    df = pd.DataFrame(blocked_ips)
    preferred = ["ip_address", "reason", "blocked_at"]
    cols = [c for c in preferred if c in df.columns] + [c for c in df.columns if c not in preferred]
    return df[cols]
