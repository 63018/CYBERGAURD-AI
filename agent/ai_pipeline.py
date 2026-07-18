"""
agent/ai_pipeline.py
======================
Ties every stage of the architecture together:

    Queue -> Isolation Forest -> Risk Score -> [escalate?] -> Gemini/Local AI
    -> Threat Decision -> Mitigation Engine -> Database -> Dashboard

`run_monitor_loop` is Thread 2: it blocks on the shared queue, pulls each
incoming log (from either the normal traffic generator or the threat
simulator), scores it, optionally escalates it to the Tier-2 AI, persists
everything, and triggers mitigation when a real threat is confirmed.
"""

import queue
import threading

from agent.gemini_client import get_threat_verdict
from agent.risk_engine import evaluate
from backend.database import insert_log, insert_threat, is_ip_blocked
from backend.logger import get_logger
from backend.mitigation import apply_mitigation
from backend.queue_manager import log_queue, record_threat
from backend.utils import new_id, utc_now_iso

logger = get_logger("agent.ai_pipeline")


def process_single_log(log_entry: dict) -> dict | None:
    """
    Run one log through the full pipeline. Returns the threat record if the
    log was escalated and classified, otherwise None (benign, Tier-1 only).

    This function is also called directly by tests / the dashboard's
    "replay sample_logs.csv" utility, independent of the background thread.
    """
    enriched = evaluate(log_entry)

    # A log from an IP already on our block-list is auto-escalated with max
    # confidence, no need to re-ask the AI - this simulates a firewall/EDR
    # short-circuit for known-bad actors.
    already_blocked = is_ip_blocked(enriched.get("ip_address", ""))

    insert_log(
        {
            "id": enriched["id"],
            "timestamp": enriched["timestamp"],
            "username": enriched.get("username"),
            "ip_address": enriched.get("ip_address"),
            "request_type": enriched.get("request_type"),
            "bytes_transferred": enriched.get("bytes_transferred"),
            "entropy": enriched.get("entropy"),
            "risk_score": enriched["risk_score"],
            "is_anomaly": int(bool(enriched["is_anomaly"])),
            "source": enriched.get("source", "unknown"),
        }
    )

    if not (enriched["escalate"] or already_blocked):
        return None

    if already_blocked:
        verdict = {
            "is_attack": True,
            "attack_type": "Repeat Offender",
            "severity": "CRITICAL",
            "confidence": 0.99,
            "reason": f"Traffic originated from {enriched.get('ip_address')}, an IP already on the block-list.",
            "mitigation_action": "BLOCK_IP",
            "_engine": "block_list_shortcircuit",
        }
    else:
        verdict = get_threat_verdict(enriched, enriched["risk_score"], enriched["explanation"])

    if not verdict.get("is_attack"):
        logger.debug("Tier-2 AI cleared log %s as benign despite anomaly flag.", enriched["id"])
        return None

    threat_record = {
        "id": new_id("thr"),
        "log_id": enriched["id"],
        "timestamp": utc_now_iso(),
        "is_attack": 1,
        "attack_type": verdict["attack_type"],
        "severity": verdict["severity"],
        "confidence": verdict["confidence"],
        "reason": verdict["reason"],
        "mitigation_action": verdict["mitigation_action"],
        "risk_score": enriched["risk_score"],
        "ai_engine": verdict.get("_engine", "unknown"),
        "username": enriched.get("username"),
        "ip_address": enriched.get("ip_address"),
    }
    insert_threat(threat_record)
    record_threat(threat_record)

    apply_mitigation(threat_record)

    return threat_record


def run_monitor_loop(stop_event: threading.Event) -> None:
    """
    Thread target: continuously pull logs from the shared queue and process
    them through the full detection/response pipeline until stop_event fires.
    """
    logger.info("AI monitoring thread started (Tier-1 Isolation Forest + Tier-2 AI).")
    while not stop_event.is_set():
        try:
            log_entry = log_queue.get(timeout=0.5)
        except queue.Empty:
            continue

        try:
            process_single_log(log_entry)
        except Exception as exc:  # noqa: BLE001 - the monitor loop must never die
            logger.error("Error processing log %s: %s", log_entry.get("id", "?"), exc)
        finally:
            log_queue.task_done()

    logger.info("AI monitoring thread stopped.")
