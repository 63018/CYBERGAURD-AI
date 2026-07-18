"""
backend/queue_manager.py
=========================
The shared pipeline queue that connects the traffic generator / threat
simulator threads (producers) to the AI monitoring thread (consumer).

We centralize the queue instance here (rather than passing it around as a
constructor argument everywhere) so any module can `from backend.queue_manager
import log_queue` and immediately participate in the pipeline. A bounded
`Queue` (maxsize) provides natural back-pressure: if the AI consumer falls
behind, producers block briefly instead of exhausting memory.

We also keep small in-memory ring buffers of recent activity that the
Streamlit dashboard polls directly, avoiding a database round-trip on every
refresh tick for hot-path "live" widgets.
"""

import queue
import threading
from collections import deque
from typing import Deque, Dict, List

# The main pipeline: raw log dicts flow from producers to the AI monitor.
log_queue: "queue.Queue[dict]" = queue.Queue(maxsize=2000)

# Ring buffers for dashboard "live" views (thread-safe via deque's atomic
# append/pop plus a guarding lock for iteration/snapshotting).
_buffer_lock = threading.Lock()
_MAX_BUFFER = 300

_recent_logs: Deque[dict] = deque(maxlen=_MAX_BUFFER)
_recent_threats: Deque[dict] = deque(maxlen=_MAX_BUFFER)

# Simple runtime counters the dashboard's "System Health" page reads.
_stats_lock = threading.Lock()
_stats: Dict[str, int] = {
    "logs_processed": 0,
    "threats_detected": 0,
    "mitigations_applied": 0,
    "gemini_calls": 0,
    "local_ai_calls": 0,
    "gemini_failures": 0,
}


def push_log(log_entry: dict) -> None:
    """Producer-side helper: enqueue a raw log for AI analysis."""
    log_queue.put(log_entry)
    with _buffer_lock:
        _recent_logs.append(log_entry)
    with _stats_lock:
        _stats["logs_processed"] += 1


def record_threat(threat: dict) -> None:
    with _buffer_lock:
        _recent_threats.append(threat)
    with _stats_lock:
        _stats["threats_detected"] += 1


def record_mitigation() -> None:
    with _stats_lock:
        _stats["mitigations_applied"] += 1


def record_ai_call(engine: str, success: bool = True) -> None:
    with _stats_lock:
        if engine == "gemini":
            _stats["gemini_calls"] += 1
            if not success:
                _stats["gemini_failures"] += 1
        else:
            _stats["local_ai_calls"] += 1


def get_recent_logs() -> List[dict]:
    with _buffer_lock:
        return list(_recent_logs)


def get_recent_threats() -> List[dict]:
    with _buffer_lock:
        return list(_recent_threats)


def get_stats() -> Dict[str, int]:
    with _stats_lock:
        return dict(_stats)


def queue_depth() -> int:
    return log_queue.qsize()
