"""
agent/risk_engine.py
=====================
Thin orchestration layer sitting directly on top of the Isolation Forest.
It answers one question for the ai_pipeline: "given this log, what is its
risk score, is it anomalous, and does it warrant Tier-2 escalation?"

Separating this from anomaly_detector.py keeps the sklearn-specific code
isolated from policy decisions (the escalation threshold), so the threshold
logic can evolve (e.g. per-user adaptive thresholds) without touching the
model wrapper.
"""

import config
from agent.anomaly_detector import detector
from backend.logger import get_logger

logger = get_logger("agent.risk_engine")


def evaluate(log_entry: dict) -> dict:
    """
    Run Tier-1 risk scoring on a log entry and decide whether it should be
    escalated to Tier-2 (Gemini / local mock AI) analysis.

    Returns a dict merged onto the original log entry with:
        risk_score, is_anomaly, explanation, escalate (bool)
    """
    risk_score, is_anomaly, explanation = detector.score(log_entry)

    escalate = risk_score >= config.RISK_ESCALATION_THRESHOLD or is_anomaly

    if escalate:
        logger.info(
            "Escalating log %s (user=%s, ip=%s) to Tier-2 AI: %s",
            log_entry.get("id"), log_entry.get("username"), log_entry.get("ip_address"), explanation,
        )

    enriched = dict(log_entry)
    enriched.update(
        {
            "risk_score": risk_score,
            "is_anomaly": is_anomaly,
            "explanation": explanation,
            "escalate": escalate,
        }
    )
    return enriched
