# 🛡️ CyberGuard AI

**Autonomous AI-Driven Cybersecurity Monitoring Agent**

CyberGuard AI is a two-tier, multi-threaded security monitoring platform
that continuously watches simulated network/system activity, flags
anomalies with an unsupervised Isolation Forest model, escalates
suspicious events to a generative AI reasoning layer (Gemini 2.5 Flash,
with a zero-dependency local fallback), and automatically simulates a
mitigation response — all visualized on a live, dark-themed Streamlit
dashboard.

> Built as a hackathon project. All "network traffic" and "mitigation
> actions" (blocking IPs, revoking access, isolating devices) are
> synthetic simulations for demonstration purposes — no real systems are
> contacted.

![Logo](assets/logo.png)

---

## ✨ Features

- **Continuous monitoring** — a background thread generates realistic
  benign traffic forever; a second thread analyzes every event in real time.
- **Two-tier AI detection**
  - Tier 1: unsupervised **Isolation Forest** (scikit-learn), scores every
    log 0–100 for anomalousness in microseconds.
  - Tier 2: **Gemini 2.5 Flash** returns a structured JSON threat verdict
    (attack type, severity, confidence, recommended mitigation) for
    anything Tier 1 flags — with an automatic, deterministic **Local Mock
    AI** fallback if no API key is configured or the API call fails for
    any reason. The app never crashes.
- **Automated mitigation simulation** — `BLOCK_IP`, `REVOKE_USER_ACCESS`,
  `ISOLATE_DEVICE`, `GENERATE_ALERT`, `LOG_INCIDENT`.
- **Interactive Cyber Thief Simulator** — CLI menu (and matching dashboard
  buttons) to launch Brute Force, Data Exfiltration, Insider Threat, and
  Malware Beacon attack patterns on demand.
- **Live, dark-themed Streamlit dashboard** with 8 pages: Overview, Live
  Monitor, Threat Map, Incident History, Blocked IPs, Analytics, Attack
  Simulator, and System Health.
- **CSV/JSON incident reports**, exportable straight from the dashboard.
- **SQLite persistence** shared between the CLI process and the dashboard
  process, so simulated attacks from either surface appear everywhere.

---

## 🏗️ Architecture

```
Normal Traffic Generator (Thread 1) ──┐
                                       ├──▶ Shared Queue ──▶ Isolation Forest ──▶ Risk Score
Cyber Thief Simulator (Main Thread) ──┘                                            │
                                                                     risk >= threshold?
                                                                                     │
                                                                                    Yes
                                                                                     ▼
                                                                        Gemini 2.5 Flash
                                                                     (falls back to Local
                                                                        Mock AI on failure)
                                                                                     │
                                                                                     ▼
                                                                          Threat Decision
                                                                                     │
                                                                                     ▼
                                                                         Mitigation Engine
                                                                                     │
                                                                                     ▼
                                                                          SQLite Database
                                                                                     │
                                                                                     ▼
                                                                       Streamlit Dashboard
```

Full Mermaid flowchart and sequence diagrams: [`docs/architecture.md`](docs/architecture.md).
Step-by-step operational walkthrough: [`docs/workflow.md`](docs/workflow.md).

---

## 📂 Folder Structure

```
CyberGuardAI/
├── main.py                 # CLI entry point: starts background threads + interactive simulator
├── config.py                # Central configuration (env-driven)
├── sample_logs.csv          # Pre-generated demo dataset (benign + 4 attack scenarios)
├── requirements.txt
├── .env.example
│
├── agent/                   # AI decision-making layer
│   ├── feature_extractor.py    # Raw log -> numeric feature vector
│   ├── anomaly_detector.py     # Isolation Forest (Tier 1)
│   ├── risk_engine.py          # Escalation policy
│   ├── prompt_templates.py     # Gemini system + user prompts
│   ├── gemini_client.py        # Gemini 2.5 Flash client + Local Mock AI fallback (Tier 2)
│   └── ai_pipeline.py          # Orchestrates the full detect -> decide -> mitigate flow
│
├── backend/                 # Infrastructure layer
│   ├── queue_manager.py        # Shared thread-safe queue + live ring buffers + stats
│   ├── traffic_generator.py    # Thread 1: benign traffic
│   ├── thief_simulator.py      # Main thread: interactive attack menu
│   ├── database.py             # SQLite persistence (logs, threats, mitigations, blocked_ips)
│   ├── mitigation.py           # Simulated automated response engine
│   ├── logger.py               # Color console + rotating file logging
│   └── utils.py                # Shared helpers (entropy, IDs, timestamps, ...)
│
├── dashboard/                # Streamlit UI
│   ├── app.py                   # Multi-page app + background thread bootstrap
│   ├── components.py            # Reusable UI widgets (cards, headers, live feed)
│   ├── charts.py                 # Plotly chart builders
│   ├── tables.py                  # DataFrame formatting helpers
│   └── theme.py                    # Dark cybersecurity CSS + color palette
│
├── reports/
│   └── report_generator.py      # CSV / JSON / consolidated summary export
│
├── data/                     # Runtime SQLite DB + blocked_ips.json + log file (git-ignored)
├── docs/
│   ├── architecture.md          # Mermaid diagrams + design rationale
│   └── workflow.md              # End-to-end operational walkthrough
└── assets/
    └── logo.png
```

---

## 🚀 Installation

```bash
git clone <your-repo-url>
cd CyberGuardAI

python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

pip install -r requirements.txt

cp .env.example .env            # optional: add GEMINI_API_KEY to enable live Gemini calls
```

CyberGuard AI runs perfectly **without** a Gemini API key — it automatically
uses the built-in Local Mock AI. Add a key to `.env` only if you want live
Gemini 2.5 Flash reasoning.

---

## ▶️ Run Instructions

**Terminal 1 — background monitoring + interactive attack simulator:**
```bash
python main.py
```
This trains the Isolation Forest, starts the traffic generator and AI
monitor threads, and drops you into the CLI attack menu.

**Terminal 2 — live dashboard:**
```bash
streamlit run dashboard/app.py
```
Opens at `http://localhost:8501`. The dashboard also starts its own copy of
the background threads on first load (via `st.cache_resource`), so you can
run it standalone too — you don't strictly need `main.py` running, though
using both together lets you drive attacks from the CLI while watching them
resolve in the browser.

Both processes read/write the same `data/incidents.db`, so activity from
either surface shows up everywhere.

---

## 🧪 Try It

1. Launch both terminals above.
2. In the CLI menu (or the dashboard's **Attack Simulator** page), trigger
   **Brute Force Attack**.
3. Switch to the dashboard's **Live Monitor** page — within a couple of
   seconds you'll see the `AUTH_FAILURE` events, their risk scores spike,
   and a new threat card appear with `mitigation_action: BLOCK_IP`.
4. Check the **Blocked IPs** page — the attacking IP is now listed.
5. Visit **Analytics** to export a CSV/JSON incident report.

---

## ⚙️ Configuration Reference

All settings live in `config.py` and can be overridden via `.env` — see
[`.env.example`](.env.example) for the full list, including:

| Variable | Purpose | Default |
|---|---|---|
| `GEMINI_API_KEY` | Enables live Tier-2 Gemini calls | *(empty → local fallback)* |
| `FORCE_LOCAL_AI` | Always use the local rule-based AI | `false` |
| `RISK_ESCALATION_THRESHOLD` | Risk score (0–100) that triggers Tier-2 analysis | `55` |
| `IFOREST_CONTAMINATION` | Expected anomaly fraction for the Isolation Forest | `0.05` |
| `NORMAL_TRAFFIC_INTERVAL` | Seconds between synthetic benign log events | `0.8` |
| `DASHBOARD_REFRESH_SECONDS` | Dashboard auto-refresh interval | `2.0` |

---

## 🔭 Future Improvements

- Replace the synthetic traffic generator with a real log ingestion adapter
  (syslog, CloudTrail, Windows Event Log) for production use.
- Add supervised fine-tuning of the anomaly model once labeled incident
  data accumulates.
- Real mitigation integrations (cloud security groups, IAM APIs, EDR
  agents) behind the same `mitigation.py` interface.
- Multi-tenant support with per-team dashboards and role-based access.
- WebSocket-based dashboard updates instead of polling, for lower latency.

---

## 📜 License

MIT — see [`LICENSE`](LICENSE).
