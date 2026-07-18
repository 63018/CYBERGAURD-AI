"""
agent/feature_extractor.py
============================
Converts raw log dictionaries into the fixed-width numeric feature vectors
that the Isolation Forest model requires.

Feature engineering choices (documented for teammates / judges):
  1. bytes_transferred      - raw magnitude, most exfiltration signal
  2. log_bytes              - log1p-scaled bytes, tames the huge exfil outliers
  3. entropy                - Shannon entropy of the payload sample
  4. is_auth_failure        - binary flag, core brute-force signal
  5. is_admin_access        - binary flag, core insider-threat signal
  6. is_beacon              - binary flag, core malware C2 signal
  7. hour_of_day_sin/cos    - cyclical encoding of time, flags off-hours activity
"""

import math
from datetime import datetime

import numpy as np

FEATURE_NAMES = [
    "bytes_transferred",
    "log_bytes",
    "entropy",
    "is_auth_failure",
    "is_admin_access",
    "is_beacon",
    "hour_sin",
    "hour_cos",
]


def _hour_of_day(timestamp_iso: str) -> int:
    try:
        dt = datetime.fromisoformat(timestamp_iso)
        return dt.hour
    except (ValueError, TypeError):
        return datetime.utcnow().hour


def extract_features(log_entry: dict) -> list[float]:
    """Transform a single raw log dict into an ordered numeric feature vector."""
    bytes_transferred = float(log_entry.get("bytes_transferred", 0) or 0)
    entropy = float(log_entry.get("entropy", 0.0) or 0.0)
    request_type = str(log_entry.get("request_type", ""))
    hour = _hour_of_day(log_entry.get("timestamp", ""))

    hour_sin = math.sin(2 * math.pi * hour / 24)
    hour_cos = math.cos(2 * math.pi * hour / 24)

    return [
        bytes_transferred,
        math.log1p(bytes_transferred),
        entropy,
        1.0 if request_type == "AUTH_FAILURE" else 0.0,
        1.0 if request_type == "ADMIN_ACCESS" else 0.0,
        1.0 if request_type == "OUTBOUND_BEACON" else 0.0,
        hour_sin,
        hour_cos,
    ]


def extract_feature_matrix(log_entries: list[dict]) -> np.ndarray:
    """Vectorized helper for training / batch scoring."""
    return np.array([extract_features(entry) for entry in log_entries], dtype=float)
