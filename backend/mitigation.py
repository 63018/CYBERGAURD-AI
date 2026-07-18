"""
backend/mitigation.py
======================
Simulated automated response engine.

IMPORTANT: This is a HACKATHON SIMULATION. No real firewall, IAM system, or
EDR agent is contacted. "Blocking an IP" means writing it to our own
blocked_ips table/JSON file, which the dashboard then visualizes and which
the Isolation Forest / pipeline can consult to short-circuit already-known
attackers. This keeps the demo self-contained and safe to run anywhere.
"""

import time

import config
from backend.database import insert_mitigation, upsert_blocked_ip, write_setting_json, fetch_all
from backend.logger import get_logger
from backend.queue_manager import record_mitigation
from backend.utils import new_id, utc_now_iso

logger = get_logger("backend.mitigation")


def _sync_blocked_ips_json() -> None:
    """Mirror the blocked_ips table out to data/blocked_ips.json for easy inspection."""
    rows = fetch_all("blocked_ips", limit=10_000, order_by="blocked_at DESC")
    write_setting_json(config.BLOCKED_IPS_PATH, rows)


def apply_mitigation(threat: dict) -> dict:
    """
    Execute the mitigation action recommended by the AI pipeline for a given
    threat and persist a record of what was (simulated to be) done.

    Returns the mitigation record dict that was stored.
    """
    start = time.perf_counter()
    action = threat.get("mitigation_action", "GENERATE_ALERT")
    ip_address = threat.get("ip_address", "unknown")
    username = threat.get("username", "unknown")

    if action == "BLOCK_IP":
        target = ip_address
        upsert_blocked_ip(ip_address, threat.get("attack_type", "unknown"), utc_now_iso(), threat["id"])
        _sync_blocked_ips_json()
        status = f"IP {ip_address} added to block-list"
        logger.critical("MITIGATION: BLOCK_IP -> %s", ip_address)

    elif action == "REVOKE_USER_ACCESS":
        target = username
        status = f"Access credentials revoked for user '{username}' (simulated)"
        logger.critical("MITIGATION: REVOKE_USER_ACCESS -> %s", username)

    elif action == "ISOLATE_DEVICE":
        target = ip_address
        status = f"Host {ip_address} isolated from the network (simulated)"
        logger.critical("MITIGATION: ISOLATE_DEVICE -> %s", ip_address)

    elif action == "GENERATE_ALERT":
        target = username or ip_address
        status = "SOC alert generated for on-call analyst review"
        logger.warning("MITIGATION: GENERATE_ALERT -> %s", target)

    else:  # LOG_INCIDENT or unrecognized action -> safest default
        action = "LOG_INCIDENT"
        target = username or ip_address
        status = "Incident logged for audit trail"
        logger.info("MITIGATION: LOG_INCIDENT -> %s", target)

    latency_ms = round((time.perf_counter() - start) * 1000, 2)

    mitigation_record = {
        "id": new_id("mit"),
        "threat_id": threat["id"],
        "timestamp": utc_now_iso(),
        "action": action,
        "target": target,
        "status": status,
        "latency_ms": latency_ms,
        "details": threat.get("reason", ""),
    }
    insert_mitigation(mitigation_record)
    record_mitigation()
    return mitigation_record
