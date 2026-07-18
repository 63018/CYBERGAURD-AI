"""
backend/thief_simulator.py
============================
The interactive "Cyber Thief Simulator" that runs on the MAIN thread of
main.py. It presents a menu so a live demo audience can trigger realistic
attack patterns on demand and immediately watch CyberGuard AI detect and
respond to them in the dashboard.

Each attack function pushes a short burst of malicious-looking logs onto the
same shared queue the normal traffic generator uses, so they flow through
the identical Isolation Forest -> Gemini -> Mitigation pipeline as real
traffic would.
"""

import random
import time

import config
from backend.logger import get_logger
from backend.queue_manager import push_log
from backend.utils import new_id, random_ip, random_string, shannon_entropy, utc_now_iso

logger = get_logger("backend.thief_simulator")

_MENU = """
==================================================================
                CYBERGUARD AI - THREAT SIMULATOR
==================================================================
  1) Brute Force Attack      - rapid AUTH_FAILURE flood
  2) Data Exfiltration       - massive outbound byte transfer
  3) Insider Threat          - unauthorized admin access
  4) Malware Beacon          - repeated suspicious outbound calls
  5) Exit simulator
==================================================================
"""


def _emit(log_entry: dict) -> None:
    push_log(log_entry)
    logger.critical(
        "[SIMULATED ATTACK] %-10s user=%-8s ip=%-15s bytes=%-8s entropy=%.2f",
        log_entry["request_type"], log_entry["username"], log_entry["ip_address"],
        log_entry["bytes_transferred"], log_entry["entropy"],
    )


def simulate_brute_force(bursts: int = 12) -> None:
    """Rapid-fire AUTH_FAILURE logs from a single external IP against one user."""
    target_user = random.choice(config.SIMULATED_USERS)
    attacker_ip = random_ip(internal=False)
    print(f"\n>> Launching brute force against '{target_user}' from {attacker_ip} ...")
    for _ in range(bursts):
        payload = random_string(16)
        log_entry = {
            "id": new_id("log"),
            "timestamp": utc_now_iso(),
            "username": target_user,
            "ip_address": attacker_ip,
            "request_type": "AUTH_FAILURE",
            "bytes_transferred": random.randint(80, 200),
            "entropy": round(shannon_entropy(payload), 3),
            "risk_score": None,
            "is_anomaly": None,
            "source": "simulator_brute_force",
        }
        _emit(log_entry)
        time.sleep(0.15)
    print(">> Brute force burst complete. Watch the dashboard for detection.\n")


def simulate_data_exfiltration() -> None:
    """A single, abnormally huge outbound file transfer with high entropy (encrypted-looking)."""
    target_user = random.choice(config.SIMULATED_USERS)
    internal_ip = random.choice(config.SIMULATED_INTERNAL_IPS)
    print(f"\n>> Simulating data exfiltration by '{target_user}' from {internal_ip} ...")
    payload = random_string(64)
    log_entry = {
        "id": new_id("log"),
        "timestamp": utc_now_iso(),
        "username": target_user,
        "ip_address": internal_ip,
        "request_type": "FILE_DOWNLOAD",
        "bytes_transferred": random.randint(5_000_000, 25_000_000),
        "entropy": round(shannon_entropy(payload), 3),
        "risk_score": None,
        "is_anomaly": None,
        "source": "simulator_exfiltration",
    }
    _emit(log_entry)
    print(">> Exfiltration event injected. Watch the dashboard for detection.\n")


def simulate_insider_threat() -> None:
    """A low-privilege user suddenly performing an ADMIN_ACCESS action off-hours."""
    target_user = random.choice(config.SIMULATED_USERS)
    internal_ip = random.choice(config.SIMULATED_INTERNAL_IPS)
    print(f"\n>> Simulating insider threat: '{target_user}' escalating to admin access ...")
    payload = random_string(20)
    log_entry = {
        "id": new_id("log"),
        "timestamp": utc_now_iso(),
        "username": target_user,
        "ip_address": internal_ip,
        "request_type": "ADMIN_ACCESS",
        "bytes_transferred": random.randint(2000, 9000),
        "entropy": round(shannon_entropy(payload), 3),
        "risk_score": None,
        "is_anomaly": None,
        "source": "simulator_insider_threat",
    }
    _emit(log_entry)
    print(">> Insider threat event injected. Watch the dashboard for detection.\n")


def simulate_malware_beacon(pulses: int = 6) -> None:
    """Repeated, evenly-spaced outbound calls to the same external IP: classic C2 beaconing."""
    target_user = random.choice(config.SIMULATED_USERS)
    c2_ip = random_ip(internal=False)
    print(f"\n>> Simulating malware beacon from '{target_user}' to C2 {c2_ip} ...")
    for _ in range(pulses):
        payload = random_string(32)
        log_entry = {
            "id": new_id("log"),
            "timestamp": utc_now_iso(),
            "username": target_user,
            "ip_address": c2_ip,
            "request_type": "OUTBOUND_BEACON",
            "bytes_transferred": random.randint(150, 300),
            "entropy": round(shannon_entropy(payload), 3),
            "risk_score": None,
            "is_anomaly": None,
            "source": "simulator_malware_beacon",
        }
        _emit(log_entry)
        time.sleep(0.4)
    print(">> Beacon pattern complete. Watch the dashboard for detection.\n")


def run_simulator_menu() -> None:
    """
    Blocking, interactive CLI menu that runs on the MAIN thread.
    Background threads (traffic generator, AI monitor, dashboard launcher
    hint) keep running concurrently while the operator drives attacks here.
    """
    print(_MENU)
    while True:
        choice = input("Select an attack to simulate [1-5]: ").strip()
        if choice == "1":
            simulate_brute_force()
        elif choice == "2":
            simulate_data_exfiltration()
        elif choice == "3":
            simulate_insider_threat()
        elif choice == "4":
            simulate_malware_beacon()
        elif choice == "5":
            print("Exiting threat simulator. Background monitoring continues.")
            break
        else:
            print("Invalid choice. Please enter a number from 1 to 5.")
        print(_MENU)
