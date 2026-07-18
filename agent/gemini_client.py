"""
agent/gemini_client.py
========================
Tier-2 AI client: calls Gemini 2.5 Flash for a structured threat verdict,
and transparently falls back to a deterministic, rule-based "Local Mock AI"
whenever Gemini is unavailable for any reason.

Guarantee: this module NEVER raises an exception up to its caller. Every
failure mode (missing key, network error, malformed response, rate limit)
is caught and results in a graceful fallback, because a hackathon demo
cannot afford to crash mid-presentation.
"""

import json
import re
import time

import config
from agent.prompt_templates import SYSTEM_INSTRUCTION, build_user_prompt
from backend.logger import get_logger
from backend.queue_manager import record_ai_call

logger = get_logger("agent.gemini_client")

_VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
_VALID_ACTIONS = {"BLOCK_IP", "REVOKE_USER_ACCESS", "ISOLATE_DEVICE", "GENERATE_ALERT", "LOG_INCIDENT"}

_JSON_BLOCK_RE = re.compile(r"\{.*\}", re.DOTALL)

# Lazily-initialized Gemini SDK client. We avoid importing/instantiating the
# SDK at module import time so the app still runs even if the package or key
# is missing.
_genai_client = None
_genai_import_failed = False


def _get_client():
    """Lazily construct (and cache) the google-genai client, if possible."""
    global _genai_client, _genai_import_failed
    if _genai_client is not None:
        return _genai_client
    if _genai_import_failed:
        return None
    try:
        from google import genai  # imported here so a missing package never breaks startup

        _genai_client = genai.Client(api_key=config.GEMINI_API_KEY)
        return _genai_client
    except Exception as exc:  # noqa: BLE001
        logger.error("Failed to initialize Gemini SDK client: %s", exc)
        _genai_import_failed = True
        return None


def _extract_json(text: str) -> dict | None:
    """Robustly pull a JSON object out of a model response, tolerating stray text/fences."""
    text = text.strip()
    text = text.replace("```json", "").replace("```", "").strip()
    match = _JSON_BLOCK_RE.search(text)
    candidate = match.group(0) if match else text
    try:
        return json.loads(candidate)
    except json.JSONDecodeError:
        return None


def _sanitize_verdict(verdict: dict, log_entry: dict, risk_score: float) -> dict:
    """Fill in any missing/invalid fields with safe defaults so the schema is always complete."""
    is_attack = bool(verdict.get("is_attack", risk_score >= config.RISK_ESCALATION_THRESHOLD))
    attack_type = str(verdict.get("attack_type") or ("Unclassified Anomaly" if is_attack else "None"))

    severity = str(verdict.get("severity", "")).upper()
    if severity not in _VALID_SEVERITIES:
        severity = "HIGH" if risk_score >= 80 else "MEDIUM" if risk_score >= 55 else "LOW"

    try:
        confidence = float(verdict.get("confidence", 0.5))
    except (TypeError, ValueError):
        confidence = 0.5
    confidence = max(0.0, min(1.0, confidence))

    reason = str(verdict.get("reason") or "AI analysis based on statistical anomaly indicators.")

    action = str(verdict.get("mitigation_action", "")).upper()
    if action not in _VALID_ACTIONS:
        action = "GENERATE_ALERT" if is_attack else "LOG_INCIDENT"

    return {
        "is_attack": is_attack,
        "attack_type": attack_type,
        "severity": severity,
        "confidence": confidence,
        "reason": reason,
        "mitigation_action": action,
    }


def _local_mock_ai(log_entry: dict, risk_score: float, explanation: str) -> dict:
    """
    Deterministic, rule-based fallback AI. Mirrors the classification rules
    given to Gemini in prompt_templates.SYSTEM_INSTRUCTION so behavior stays
    consistent whether or not the live API is available.
    """
    request_type = log_entry.get("request_type", "")
    bytes_transferred = log_entry.get("bytes_transferred", 0) or 0
    entropy = log_entry.get("entropy", 0.0) or 0.0

    if request_type == "AUTH_FAILURE":
        verdict = {
            "is_attack": True,
            "attack_type": "Brute Force Attack",
            "severity": "HIGH" if risk_score >= 70 else "MEDIUM",
            "confidence": min(0.95, 0.6 + risk_score / 200),
            "reason": f"Repeated AUTH_FAILURE from {log_entry.get('ip_address')} against user "
                      f"{log_entry.get('username')}. {explanation}",
            "mitigation_action": "BLOCK_IP",
        }
    elif request_type == "OUTBOUND_BEACON":
        verdict = {
            "is_attack": True,
            "attack_type": "Malware Communication",
            "severity": "CRITICAL" if risk_score >= 80 else "HIGH",
            "confidence": min(0.95, 0.65 + risk_score / 200),
            "reason": f"Periodic outbound beacon traffic to {log_entry.get('ip_address')} resembles "
                      f"C2 communication. {explanation}",
            "mitigation_action": "ISOLATE_DEVICE",
        }
    elif request_type == "ADMIN_ACCESS":
        verdict = {
            "is_attack": True,
            "attack_type": "Insider Threat",
            "severity": "HIGH",
            "confidence": min(0.9, 0.6 + risk_score / 200),
            "reason": f"Unexpected privileged admin access by {log_entry.get('username')}. {explanation}",
            "mitigation_action": "REVOKE_USER_ACCESS",
        }
    elif bytes_transferred > 1_000_000 or entropy > 5.5:
        verdict = {
            "is_attack": True,
            "attack_type": "Data Exfiltration",
            "severity": "CRITICAL" if bytes_transferred > 10_000_000 else "HIGH",
            "confidence": min(0.95, 0.6 + risk_score / 200),
            "reason": f"Abnormally large/entropic transfer ({bytes_transferred:,} bytes, "
                      f"entropy {entropy:.2f}). {explanation}",
            "mitigation_action": "REVOKE_USER_ACCESS",
        }
    elif risk_score >= config.RISK_ESCALATION_THRESHOLD:
        verdict = {
            "is_attack": True,
            "attack_type": "Unclassified Anomaly",
            "severity": "MEDIUM",
            "confidence": 0.5,
            "reason": f"Statistical anomaly without a matching known signature. {explanation}",
            "mitigation_action": "GENERATE_ALERT",
        }
    else:
        verdict = {
            "is_attack": False,
            "attack_type": "None",
            "severity": "LOW",
            "confidence": 0.4,
            "reason": "Log falls within normal behavioral baseline.",
            "mitigation_action": "LOG_INCIDENT",
        }

    record_ai_call("local", success=True)
    sanitized = _sanitize_verdict(verdict, log_entry, risk_score)
    sanitized["_engine"] = "local_mock"
    return sanitized


def get_threat_verdict(log_entry: dict, risk_score: float, explanation: str) -> dict:
    """
    Main entry point used by agent/ai_pipeline.py.

    Attempts Gemini 2.5 Flash first (unless disabled/forced-local/no key),
    and ALWAYS returns a fully-populated, schema-valid verdict dict even on
    total failure, by falling back to the local mock AI.
    """
    use_gemini = (
        not config.FORCE_LOCAL_AI
        and bool(config.GEMINI_API_KEY)
    )

    if not use_gemini:
        logger.debug("Using Local Mock AI (Gemini disabled or no API key configured).")
        return _local_mock_ai(log_entry, risk_score, explanation)

    client = _get_client()
    if client is None:
        logger.warning("Gemini client unavailable; falling back to Local Mock AI.")
        record_ai_call("gemini", success=False)
        return _local_mock_ai(log_entry, risk_score, explanation)

    try:
        prompt = build_user_prompt(log_entry, risk_score, explanation)
        response = client.models.generate_content(
            model=config.GEMINI_MODEL,
            contents=prompt,
            config={
                "system_instruction": SYSTEM_INSTRUCTION,
                "temperature": 0.2,
                "response_mime_type": "application/json",
            },
        )
        raw_text = getattr(response, "text", None) or ""
        parsed = _extract_json(raw_text)

        if parsed is None:
            logger.error("Gemini response was not valid JSON; falling back to Local Mock AI. Raw: %.200s", raw_text)
            record_ai_call("gemini", success=False)
            return _local_mock_ai(log_entry, risk_score, explanation)

        record_ai_call("gemini", success=True)
        verdict = _sanitize_verdict(parsed, log_entry, risk_score)
        verdict["_engine"] = "gemini"
        return verdict

    except Exception as exc:  # noqa: BLE001 - any SDK/network/rate-limit failure lands here
        logger.error("Gemini call failed (%s); falling back to Local Mock AI.", exc)
        record_ai_call("gemini", success=False)
        return _local_mock_ai(log_entry, risk_score, explanation)
