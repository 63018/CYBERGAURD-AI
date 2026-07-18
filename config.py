"""
config.py
=========
Central configuration for CyberGuard AI.

Every tunable constant in the platform lives here so the rest of the
codebase never hard-codes a magic number. Values can be overridden with
environment variables (see .env.example) without touching any code.
"""

import os
from pathlib import Path
from dotenv import load_dotenv

# Load variables from a .env file if one is present in the project root.
load_dotenv()

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

DATABASE_PATH = DATA_DIR / "incidents.db"
BLOCKED_IPS_PATH = DATA_DIR / "blocked_ips.json"
SAMPLE_LOGS_PATH = BASE_DIR / "sample_logs.csv"
LOG_FILE_PATH = DATA_DIR / "cyberguard.log"

REPORTS_DIR = BASE_DIR / "reports" / "generated"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Gemini / AI configuration
# ---------------------------------------------------------------------------
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
GEMINI_TIMEOUT_SECONDS = int(os.getenv("GEMINI_TIMEOUT_SECONDS", "20"))

# If True, the pipeline will skip Gemini entirely and always use the local
# rule-based mock AI. Useful for offline demos or CI.
FORCE_LOCAL_AI = os.getenv("FORCE_LOCAL_AI", "false").lower() == "true"

# ---------------------------------------------------------------------------
# Anomaly detection (Isolation Forest) configuration
# ---------------------------------------------------------------------------
ISOLATION_FOREST_CONTAMINATION = float(os.getenv("IFOREST_CONTAMINATION", "0.05"))
ISOLATION_FOREST_ESTIMATORS = int(os.getenv("IFOREST_ESTIMATORS", "150"))
RANDOM_STATE = 42

# Risk score threshold above which a log is escalated to the Tier-2 AI
# (Gemini or local mock) for a full threat decision. Scale: 0-100.
RISK_ESCALATION_THRESHOLD = float(os.getenv("RISK_ESCALATION_THRESHOLD", "55"))

# ---------------------------------------------------------------------------
# Traffic generation
# ---------------------------------------------------------------------------
NORMAL_TRAFFIC_INTERVAL_SECONDS = float(os.getenv("NORMAL_TRAFFIC_INTERVAL", "0.8"))
BASELINE_TRAINING_SAMPLES = int(os.getenv("BASELINE_TRAINING_SAMPLES", "300"))

SIMULATED_USERS = [
    "alice", "bob", "carol", "dave", "erin",
    "frank", "grace", "heidi", "ivan", "judy",
]

SIMULATED_INTERNAL_IPS = [f"10.0.{octet}.{host}" for octet in range(1, 4) for host in (5, 12, 27, 44)]

REQUEST_TYPES = ["LOGIN_SUCCESS", "PAGE_VIEW", "API_REQUEST", "FILE_DOWNLOAD", "LOGOUT"]

# ---------------------------------------------------------------------------
# Mitigation engine
# ---------------------------------------------------------------------------
MITIGATION_ACTIONS = [
    "BLOCK_IP",
    "REVOKE_USER_ACCESS",
    "ISOLATE_DEVICE",
    "GENERATE_ALERT",
    "LOG_INCIDENT",
]

# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------
DASHBOARD_REFRESH_SECONDS = float(os.getenv("DASHBOARD_REFRESH_SECONDS", "2.0"))
APP_NAME = "CyberGuard AI"
APP_TAGLINE = "Autonomous AI-Driven Cybersecurity Monitoring Agent"

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
