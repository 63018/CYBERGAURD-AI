"""
backend/traffic_generator.py
=============================
Thread 1 of the architecture: an infinite generator of realistic, BENIGN
network/system activity logs. This is the "baseline noise" the Isolation
Forest learns to consider normal, and against which injected attacks (from
backend/thief_simulator.py) stand out.

Each log models a plausible enterprise SOC event: successful logins, page
views, API calls, small file downloads, and logouts from a small pool of
known internal users and IPs, with byte sizes and entropy in a realistic,
low-variance range.
"""

import random
import threading
import time

import config
from backend.logger import get_logger
from backend.queue_manager import push_log
from backend.utils import new_id, random_string, shannon_entropy, utc_now_iso

logger = get_logger("backend.traffic_generator")

# Maps each request type to a realistic byte-size range (min, max) in bytes.
_BYTE_PROFILES = {
    "LOGIN_SUCCESS": (200, 800),
    "PAGE_VIEW": (500, 4000),
    "API_REQUEST": (300, 6000),
    "FILE_DOWNLOAD": (1000, 50000),
    "LOGOUT": (100, 400),
}


def _build_normal_log() -> dict:
    """Construct a single synthetic benign log entry."""
    request_type = random.choice(config.REQUEST_TYPES)
    username = random.choice(config.SIMULATED_USERS)
    ip_address = random.choice(config.SIMULATED_INTERNAL_IPS)
    low, high = _BYTE_PROFILES[request_type]
    bytes_transferred = random.randint(low, high)

    # Normal payloads have modest entropy: short human-readable tokens.
    payload_sample = random_string(random.randint(8, 24))
    entropy = round(shannon_entropy(payload_sample), 3)

    return {
        "id": new_id("log"),
        "timestamp": utc_now_iso(),
        "username": username,
        "ip_address": ip_address,
        "request_type": request_type,
        "bytes_transferred": bytes_transferred,
        "entropy": entropy,
        "risk_score": None,     # filled in by the AI pipeline
        "is_anomaly": None,     # filled in by the AI pipeline
        "source": "normal_traffic",
    }


def generate_baseline_batch(count: int) -> list[dict]:
    """
    Synchronously generate a batch of benign logs used to TRAIN the
    Isolation Forest before live monitoring starts. Not pushed to the queue.
    """
    return [_build_normal_log() for _ in range(count)]


def run_traffic_generator_loop(stop_event: threading.Event) -> None:
    """
    Thread target: continuously generate benign logs and push them onto the
    shared pipeline queue until `stop_event` is set.
    """
    logger.info("Normal traffic generator thread started.")
    while not stop_event.is_set():
        log_entry = _build_normal_log()
        push_log(log_entry)
        time.sleep(config.NORMAL_TRAFFIC_INTERVAL_SECONDS)
    logger.info("Normal traffic generator thread stopped.")
