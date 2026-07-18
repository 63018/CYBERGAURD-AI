"""
agent/anomaly_detector.py
===========================
Tier-1 of the AI engine: an unsupervised Isolation Forest that learns what
"normal" traffic looks like from a clean baseline, then scores every
subsequent log for how anomalous it is.

Why Isolation Forest:
  - Requires no labeled attack data (we don't have any at hackathon time).
  - Naturally handles the mixed continuous/binary feature vector we build
    in feature_extractor.py.
  - `decision_function` gives a continuous anomaly score we can rescale
    into an intuitive 0-100 "risk score" for the dashboard and for the
    Tier-2 escalation threshold.
"""

import threading

import numpy as np
from sklearn.ensemble import IsolationForest

import config
from agent.feature_extractor import extract_feature_matrix, extract_features
from backend.logger import get_logger
from backend.utils import clamp

logger = get_logger("agent.anomaly_detector")


class AnomalyDetector:
    """Wraps a scikit-learn IsolationForest with train/score convenience methods."""

    def __init__(self) -> None:
        self._model: IsolationForest | None = None
        self._lock = threading.Lock()
        self._is_trained = False
        # min/max of raw decision_function scores observed at training time,
        # used to rescale future scores into a stable 0-100 range.
        self._score_floor = -0.5
        self._score_ceiling = 0.5

    def train(self, baseline_logs: list[dict]) -> None:
        """Fit the Isolation Forest on a batch of known-clean baseline logs."""
        with self._lock:
            matrix = extract_feature_matrix(baseline_logs)
            model = IsolationForest(
                n_estimators=config.ISOLATION_FOREST_ESTIMATORS,
                contamination=config.ISOLATION_FOREST_CONTAMINATION,
                random_state=config.RANDOM_STATE,
            )
            model.fit(matrix)

            raw_scores = model.decision_function(matrix)
            self._score_floor = float(np.percentile(raw_scores, 1))
            self._score_ceiling = float(np.percentile(raw_scores, 99))
            self._model = model
            self._is_trained = True

        logger.info(
            "Isolation Forest trained on %d baseline samples (score range %.3f to %.3f).",
            len(baseline_logs), self._score_floor, self._score_ceiling,
        )

    @property
    def is_trained(self) -> bool:
        return self._is_trained

    def _rescale_to_risk(self, raw_score: float) -> float:
        """
        sklearn's decision_function returns HIGH values for normal points and
        LOW (often negative) values for anomalies. We invert and rescale so
        that our risk score is 0 (totally normal) to 100 (highly anomalous).
        """
        span = max(self._score_ceiling - self._score_floor, 1e-6)
        normalized = (raw_score - self._score_floor) / span  # ~0 (anomalous) to ~1 (normal)
        risk = (1.0 - normalized) * 100.0
        return clamp(risk, 0.0, 100.0)

    def score(self, log_entry: dict) -> tuple[float, bool, str]:
        """
        Score a single log entry.

        Returns:
            (risk_score_0_to_100, is_anomaly_bool, explanation_str)
        """
        if not self._is_trained or self._model is None:
            logger.warning("score() called before training; returning neutral risk.")
            return 0.0, False, "Model not yet trained; treated as baseline."

        vector = np.array([extract_features(log_entry)])
        with self._lock:
            raw_score = float(self._model.decision_function(vector)[0])
            sklearn_flag = int(self._model.predict(vector)[0])  # -1 anomaly, 1 normal

        risk_score = round(self._rescale_to_risk(raw_score), 2)
        is_anomaly = sklearn_flag == -1 or risk_score >= config.RISK_ESCALATION_THRESHOLD
        explanation = self._explain(log_entry, risk_score)
        return risk_score, is_anomaly, explanation

    @staticmethod
    def _explain(log_entry: dict, risk_score: float) -> str:
        """Produce a short, human-readable heuristic explanation of the score."""
        reasons = []
        request_type = log_entry.get("request_type", "")
        bytes_transferred = log_entry.get("bytes_transferred", 0) or 0
        entropy = log_entry.get("entropy", 0.0) or 0.0

        if request_type == "AUTH_FAILURE":
            reasons.append("repeated authentication failure pattern")
        if request_type == "ADMIN_ACCESS":
            reasons.append("unexpected privileged access request")
        if request_type == "OUTBOUND_BEACON":
            reasons.append("periodic outbound beacon-like traffic")
        if bytes_transferred > 1_000_000:
            reasons.append(f"abnormally large transfer ({bytes_transferred:,} bytes)")
        if entropy > 5.5:
            reasons.append(f"high payload entropy ({entropy:.2f})")

        if not reasons:
            reasons.append("statistical deviation from learned baseline behavior")

        return f"Risk {risk_score:.1f}/100 - " + "; ".join(reasons)


# A process-wide singleton so the traffic generator, simulator, and dashboard
# all share one trained model instance.
detector = AnomalyDetector()
