"""
main.py
========
CyberGuard AI - CLI entry point.

This launches the full background pipeline (normal traffic generator +
AI monitoring thread) and then drops the operator into the interactive
Cyber Thief Simulator on the MAIN thread, exactly matching the architecture:

    Thread 1: Normal Traffic Generator  (backend/traffic_generator.py)
    Thread 2: AI Monitor / Pipeline     (agent/ai_pipeline.py)
    Thread 3: (the Streamlit dashboard runs as its own process - see below)
    Main Thread: Interactive Cyber Thief Simulator (backend/thief_simulator.py)

For the visual dashboard, run in a separate terminal:
    streamlit run dashboard/app.py

Both processes share the same SQLite database (data/incidents.db), so
attacks triggered from this CLI simulator appear live in the dashboard.
"""

import signal
import sys
import threading

import config
from agent.ai_pipeline import run_monitor_loop
from agent.anomaly_detector import detector
from backend.database import init_db
from backend.logger import get_logger
from backend.thief_simulator import run_simulator_menu
from backend.traffic_generator import generate_baseline_batch, run_traffic_generator_loop

logger = get_logger("main")

BANNER = r"""
  ____      _               ____                     _      _    ___
 / ___|   _| |__   ___ _ __/ ___|_   _  __ _ _ __ __| |    / \  |_ _|
| |  | | | | '_ \ / _ \ '__| |  _| | | |/ _` | '__/ _` |   / _ \  | |
| |__| |_| | |_) |  __/ |  | |_| | |_| | (_| | | | (_| |  / ___ \ | |
 \____\__, |_.__/ \___|_|   \____|\__,_|\__,_|_|  \__,_| /_/   \_\___|
      |___/
        Autonomous AI-Driven Cybersecurity Monitoring Agent
"""


def _handle_baseline_training() -> None:
    logger.info("Generating %d baseline samples to train the Isolation Forest...", config.BASELINE_TRAINING_SAMPLES)
    baseline = generate_baseline_batch(config.BASELINE_TRAINING_SAMPLES)
    detector.train(baseline)


def main() -> None:
    print(BANNER)
    logger.info("Starting CyberGuard AI...")

    init_db()
    _handle_baseline_training()

    stop_event = threading.Event()

    traffic_thread = threading.Thread(
        target=run_traffic_generator_loop, args=(stop_event,),
        name="TrafficGeneratorThread", daemon=True,
    )
    monitor_thread = threading.Thread(
        target=run_monitor_loop, args=(stop_event,),
        name="AIMonitorThread", daemon=True,
    )

    traffic_thread.start()
    monitor_thread.start()
    logger.info("Background threads started: traffic generator + AI monitor.")

    print("\nBackground monitoring is now ACTIVE.")
    print("Open a second terminal and run:  streamlit run dashboard/app.py")
    print("to view the live dashboard while you drive attacks below.\n")

    def _graceful_exit(signum, frame):  # noqa: ANN001
        print("\nShutting down CyberGuard AI...")
        stop_event.set()
        sys.exit(0)

    signal.signal(signal.SIGINT, _graceful_exit)

    try:
        run_simulator_menu()
    finally:
        stop_event.set()
        logger.info("CyberGuard AI shutting down. Background threads signaled to stop.")


if __name__ == "__main__":
    main()
