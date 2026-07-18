# CyberGuard AI - System Architecture

## 1. Overview

CyberGuard AI is a multi-threaded, two-tier AI cybersecurity monitoring
platform. Tier 1 is an unsupervised statistical model (Isolation Forest)
that scores every log for anomalousness in real time at near-zero cost.
Tier 2 is a generative AI reasoning layer (Gemini 2.5 Flash, with an
always-available local rule-based fallback) that is invoked **only** for
logs Tier 1 flags as suspicious, making the pipeline both fast and cheap
to run continuously.

## 2. High-Level Component Diagram

```mermaid
flowchart TD
    A[Normal Traffic Generator<br/>Thread 1] -->|push_log| Q[(Shared Queue<br/>queue.Queue)]
    S[Cyber Thief Simulator<br/>Main Thread] -->|push_log| Q
    D[Streamlit Dashboard<br/>separate process] -.->|reads| DB[(SQLite<br/>incidents.db)]

    Q --> M[AI Monitor Loop<br/>Thread 2]
    M --> FE[Feature Extractor]
    FE --> IF[Isolation Forest<br/>Tier 1]
    IF --> RS{Risk Score<br/> greater than or equal to Threshold?}
    RS -- No --> LOG[Log stored as benign]
    RS -- Yes --> AI[Tier 2 AI Engine]
    AI --> GEM[Gemini 2.5 Flash]
    AI --> MOCK[Local Mock AI<br/>fallback]
    GEM -->|success| VERDICT[Threat Verdict JSON]
    GEM -->|failure/timeout/no key| MOCK
    MOCK --> VERDICT
    VERDICT --> MIT[Mitigation Engine]
    MIT --> DB
    LOG --> DB
    DB --> D
```

## 3. Sequence Diagram: Anomalous Log Lifecycle

```mermaid
sequenceDiagram
    participant Sim as Threat Simulator
    participant Q as Shared Queue
    participant Mon as AI Monitor Thread
    participant IF as Isolation Forest
    participant Gem as Gemini 2.5 Flash
    participant Mock as Local Mock AI
    participant Mit as Mitigation Engine
    participant DB as SQLite Database
    participant UI as Streamlit Dashboard

    Sim->>Q: push_log(attack_event)
    Mon->>Q: get()
    Mon->>IF: extract_features + score()
    IF-->>Mon: risk_score, is_anomaly, explanation
    Mon->>DB: insert_log(...)
    alt risk_score >= threshold
        Mon->>Gem: get_threat_verdict(log, risk, explanation)
        alt Gemini available and succeeds
            Gem-->>Mon: structured JSON verdict
        else Gemini missing/fails/times out
            Mon->>Mock: local rule-based verdict
            Mock-->>Mon: structured JSON verdict
        end
        Mon->>DB: insert_threat(verdict)
        Mon->>Mit: apply_mitigation(threat)
        Mit->>DB: insert_mitigation + upsert_blocked_ip
    end
    UI->>DB: poll on auto-refresh
    DB-->>UI: latest logs, threats, mitigations
    UI-->>UI: render charts, tables, threat cards
```

## 4. Threading Model

| Thread | Module | Role |
|---|---|---|
| Thread 1 | `backend/traffic_generator.py` | Infinite generator of realistic benign logs |
| Thread 2 | `agent/ai_pipeline.py` (`run_monitor_loop`) | Consumes the shared queue, runs Tier-1 + Tier-2 AI, triggers mitigation |
| Thread 3 | Streamlit's own refresh loop (`dashboard/app.py`) | Polls SQLite and re-renders the UI on an interval |
| Main Thread | `backend/thief_simulator.py` (via `main.py`) | Interactive CLI menu for launching attack scenarios on demand |

All threads communicate through two shared, thread-safe primitives:

1. **`backend/queue_manager.py`** - a bounded `queue.Queue` for the
   producer/consumer pipeline, plus small ring buffers for the dashboard's
   "live" widgets.
2. **`data/incidents.db`** (SQLite, WAL mode) - the durable system of
   record, safely shared by the CLI process and the Streamlit process.

## 5. Two-Tier AI Design Rationale

- **Tier 1 (Isolation Forest)** trains on a clean, synthetic baseline in
  under a second and scores each log in microseconds. It has no external
  dependency and never fails, which is why it runs on *every* log.
- **Tier 2 (Gemini 2.5 Flash / Local Mock AI)** provides rich, structured
  reasoning and a specific mitigation recommendation, but costs latency and
  (for Gemini) an API call. It only runs on the ~5% of logs Tier 1 flags,
  keeping the system responsive under load.
- **Fallback guarantee**: `agent/gemini_client.py` never raises. Any
  failure (missing key, network error, malformed JSON, rate limit) is
  caught and silently routed to a deterministic local rule-based AI that
  mirrors Gemini's classification rules, so the demo never crashes and
  always produces a complete, schema-valid threat verdict.

## 6. Data Model

- `logs` - every observed event, benign or not, with its Tier-1 risk score.
- `threats` - only logs that Tier-2 AI confirmed as an attack, with full
  classification, confidence, and recommended mitigation.
- `mitigations` - the simulated response action taken for each threat.
- `blocked_ips` - the current simulated block-list, also mirrored to
  `data/blocked_ips.json` for easy inspection outside the app.
