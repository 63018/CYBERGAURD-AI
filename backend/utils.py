"""
backend/utils.py
=================
Small, dependency-free helper functions shared across the codebase.
Keeping these here avoids circular imports between agent/, backend/, and
dashboard/ modules.
"""

import math
import random
import string
import uuid
from collections import Counter
from datetime import datetime, timezone


def utc_now_iso() -> str:
    """Return the current UTC timestamp as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id(prefix: str = "evt") -> str:
    """Generate a short, readable unique identifier, e.g. 'evt-3f9a2c1b'."""
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def random_ip(internal: bool = True) -> str:
    """Generate a random IPv4 address. External IPs look like public ranges."""
    if internal:
        return f"10.0.{random.randint(1, 3)}.{random.randint(2, 254)}"
    return f"{random.randint(20, 220)}.{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}"


def random_string(length: int = 8) -> str:
    """Generate a random alphanumeric string, used to pad payload content."""
    return "".join(random.choices(string.ascii_letters + string.digits, k=length))


def shannon_entropy(data: str) -> float:
    """
    Compute the Shannon entropy (bits per character) of a string.

    Entropy is a strong signal for detecting anomalies: normal usernames,
    URLs, and small payloads have low-to-moderate entropy, while encrypted
    exfiltrated data, encoded malware beacons, or randomized attack payloads
    tend to have entropy approaching the theoretical maximum (~8 bits/byte
    for byte data, or log2(alphabet size) for text).
    """
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def clamp(value: float, low: float, high: float) -> float:
    """Clamp a numeric value into the inclusive [low, high] range."""
    return max(low, min(high, value))


def severity_from_risk(risk_score: float) -> str:
    """Map a 0-100 risk score to a human-readable severity bucket."""
    if risk_score >= 85:
        return "CRITICAL"
    if risk_score >= 65:
        return "HIGH"
    if risk_score >= 40:
        return "MEDIUM"
    return "LOW"
