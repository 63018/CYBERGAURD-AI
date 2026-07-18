# CyberGuard AI - Operational Workflow

This document walks through exactly what happens, end to end, from the
moment the application starts to the moment a threat is mitigated and
visualized.

## 1. Startup Sequence

1. `main.py` (or `dashboard/app.py`, which does the same thing on first
   load) calls `backend.database.init_db()`, creating the four SQLite
   tables if they do not already exist.
2. `backend.traffic_generator.generate_baseline_batch()` synchronously
   generates `BASELINE_TRAINING_SAMPLES` (default 300) clean, synthetic
   logs.
3. `agent.anomaly_detector.detector.train(baseline)` fits an
   `IsolationForest` on those samples and calibrates the risk-score
   rescaling range from the 1st/99th percentiles of the training scores.
4. Two daemon threads start:
   - **Traffic Generator Thread** begins pushing a new benign log onto the
     shared queue roughly every `NORMAL_TRAFFIC_INTERVAL_SECONDS`.
   - **AI Monitor Thread** begins blocking on the same queue, ready to
     process whatever arrives.
5. Control returns to either the CLI's `run_simulator_menu()` (main.py) or
   Streamlit's page rendering (dashboard/app.py).

## 2. Processing a Single Log (`agent/ai_pipeline.process_single_log`)

1. **Feature extraction** (`agent/feature_extractor.py`) converts the raw
   log dict into an 8-dimensional numeric vector: byte magnitude (raw and
   log-scaled), entropy, three attack-signature binary flags, and a
   cyclical encoding of the hour of day.
2. **Tier-1 scoring** (`agent/anomaly_detector.py`) runs the vector through
   the trained Isolation Forest, producing a 0-100 risk score, a boolean
   anomaly flag, and a short heuristic explanation string.
3. The log (with its risk score) is always persisted to the `logs` table,
   regardless of outcome - this is what powers the "Traffic Volume" and
   "Live Log Stream" dashboard widgets.
4. **Escalation check**: if the risk score clears
   `RISK_ESCALATION_THRESHOLD` (default 55) **or** the log's source IP is
   already on the block-list, the log is escalated to Tier 2.
   - IPs already on the block-list skip straight to a synthetic
     "Repeat Offender" verdict with 99% confidence - no need to re-ask the
     AI about a known-bad actor.
5. **Tier-2 verdict** (`agent/gemini_client.get_threat_verdict`):
   - If Gemini is configured and enabled, the system instruction + a
     per-event prompt (see `agent/prompt_templates.py`) is sent to
     `gemini-2.5-flash` requesting a strict JSON verdict.
   - On any failure (missing key, network error, malformed JSON, timeout,
     rate limit), the module transparently falls back to
     `_local_mock_ai()`, a deterministic rule-based classifier that mirrors
     Gemini's own instructions, guaranteeing the pipeline never crashes and
     always returns a complete verdict.
6. If the verdict's `is_attack` is `false`, processing stops here (the
   anomaly was a false positive that Tier 2 cleared).
7. Otherwise, a `threats` row is written, and
   `backend.mitigation.apply_mitigation()` executes the recommended
   response (BLOCK_IP, REVOKE_USER_ACCESS, ISOLATE_DEVICE, GENERATE_ALERT,
   or LOG_INCIDENT), writing a `mitigations` row and, for `BLOCK_IP`,
   upserting the `blocked_ips` table and its JSON mirror.

## 3. Attack Simulation Workflow

Both `main.py` (CLI menu) and the dashboard's **Attack Simulator** page
call the exact same functions in `backend/thief_simulator.py`:

| Menu Option | Function | Behavior |
|---|---|---|
| 1. Brute Force | `simulate_brute_force()` | 12 rapid `AUTH_FAILURE` logs from one external IP against one user |
| 2. Data Exfiltration | `simulate_data_exfiltration()` | One `FILE_DOWNLOAD` log with 5-25 MB transferred and high entropy |
| 3. Insider Threat | `simulate_insider_threat()` | One `ADMIN_ACCESS` log from an internal user/IP |
| 4. Malware Beacon | `simulate_malware_beacon()` | 6 evenly-spaced `OUTBOUND_BEACON` logs to one external "C2" IP |

Every simulated event flows through `push_log()` into the identical shared
queue as organic traffic, so there is no special-cased "demo path" - what
you see detected is exactly what the production pipeline would do.

## 4. Dashboard Refresh Workflow

`dashboard/app.py` uses `st.cache_resource` to guarantee the background
threads are started exactly once per server process (Streamlit reruns the
script on every interaction, but the cached runtime object persists). On
each auto-refresh tick (`DASHBOARD_REFRESH_SECONDS`, adjustable in the
sidebar), the app re-queries SQLite and the in-memory ring buffers, rebuilds
all charts/tables, and calls `st.rerun()`.

## 5. Reporting Workflow

The **Analytics** page (and `reports/report_generator.py` directly) can
export:
- A CSV snapshot of any table (`generate_csv_report`)
- A JSON snapshot of any table (`generate_json_report`)
- A consolidated incident summary with severity/attack-type breakdowns
  (`generate_full_incident_report`)

All reports are written to `reports/generated/` with a UTC timestamp in the
filename so successive exports never collide.
