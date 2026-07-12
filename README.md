# Insider Threat Detection — Hackathon Prototype
### Problem Statement 1: Privileged Access Misuse & Insider Threat Detection

A working prototype that detects misuse of privileged accounts in real time
using a hybrid **AI behavioral model + explainable rules engine**, applies
**risk-based access control**, and secures the audit trail with a
**tamper-evident, quantum-resistant-hash-chained log**.

---

## 1. What it does (mapped to the brief)

| Expected Outcome | How the prototype delivers it |
|---|---|
| Detects misuse of privileged accounts | Isolation Forest anomaly model trained on behavioral features of privileged/admin/vendor accounts |
| Identifies insider threats in real time | `/api/simulate/event` scores each event the instant it arrives |
| Uses AI-driven behavioural analysis | Unsupervised ML (Isolation Forest) over 8 behavioral features |
| Enables risk-based access control | Each event → `ALLOW` / `STEP_UP_AUTH` / `BLOCK_AND_ESCALATE` |
| Protects critical administrative systems | Extra weight on admin/config-change/permission-change actions |
| Incorporates Quantum-Proof Cryptography | SHA3-512 hash-chained audit log (tamper-evident today, designed to be swapped for full PQC signatures — see Section 5) |

---

## 2. Architecture

```
 [PAM / IAM / SIEM telemetry]  ← simulated for the prototype
              │
              ▼
     data_generator (ml_engine.py)
              │
              ▼
   ┌─────────────────────────┐
   │   InsiderThreatEngine    │
   │  ┌────────────────────┐ │
   │  │ Isolation Forest    │ │  behavioral anomaly score (0-100)
   │  │ (unsupervised ML)   │ │
   │  └────────────────────┘ │
   │  ┌────────────────────┐ │
   │  │ Rule engine         │ │  explainable risk factors
   │  │ (off-hours, geo,    │ │
   │  │ data volume, etc.)  │ │
   │  └────────────────────┘ │
   │           │              │
   │   combined risk score    │
   │           │              │
   │   risk-based decision    │  ALLOW / STEP_UP_AUTH / BLOCK_AND_ESCALATE
   └─────────────────────────┘
              │
              ▼
   SHA3-512 hash-chained audit log (tamper evidence)
              │
              ▼
     FastAPI REST API  →  Web Dashboard (static/index.html)
```

**Files:**
- `ml_engine.py` — synthetic event generator, ML model, rule engine, risk scoring, audit hash chain
- `app.py` — FastAPI backend exposing REST endpoints and serving the dashboard
- `static/index.html` — live SOC-style dashboard (KPIs, risk chart, alert table, live simulation)
- `requirements.txt` — Python dependencies

---

## 3. Install & Run

**Prerequisites:** Python 3.10+ and pip.

```bash
# 1. Unzip / enter the project folder
cd insider_threat_prototype

# 2. (Recommended) create a virtual environment
python3 -m venv venv
source venv/bin/activate        # On Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the server
uvicorn app:app --reload --port 8000
```

Now open **http://localhost:8000** in your browser — the dashboard loads
with 40 pre-seeded historical events already scored.

### Try it out
- Click **"Simulate Normal Activity"** — should mostly score low/ALLOW.
- Click **"Simulate Suspicious Activity"** — simulates an off-hours,
  high-data-volume, foreign-IP, low-trust-device privileged action. Watch
  it land as `BLOCK_AND_ESCALATE` with clear reasons listed, and the KPI
  cards / chart update live.
- The header badge shows the audit chain integrity status
  (`GET /api/audit/verify`) — tampering with any past record would flip it red.

### API Reference
| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/dashboard/stats` | KPI summary for dashboard |
| GET | `/api/alerts?limit=100` | All scored events, ranked by risk |
| GET | `/api/users/{user_id}/timeline` | Full event history for one user |
| POST | `/api/simulate/event` | Feed a new (real or simulated) event through the engine |
| GET | `/api/audit/verify` | Verify the hash-chain integrity of the audit log |

---

## 4. Demo script (for judges)

1. Open the dashboard — show KPIs and the pre-seeded risk distribution.
2. Click **Simulate Suspicious Activity** 2-3 times — show it getting caught,
   with the specific behavioral reasons listed (explainable AI, not a black box).
3. Point at the "Audit chain verified ✓" badge — explain that every decision
   is written to a hash-chained, tamper-evident log, laying the foundation
   for the quantum-safe requirement.
4. Open `/docs` (FastAPI's auto-generated Swagger UI) to show the clean,
   scalable REST API that's ready to plug into a real SOC stack.

---

## 5. Scaling this prototype to production

This prototype intentionally uses in-memory data and synthetic telemetry so
it can be demoed in minutes. To take it to production:

**Data & ingestion**
- Replace `generate_event()` with real connectors to PAM (CyberArk, BeyondTrust),
  IAM/SSO (Okta, Azure AD, Ping), and SIEM (Splunk, Elastic, Sentinel).
- Stream events through Kafka/Kinesis instead of REST calls for real-time scale.

**Storage**
- Swap the in-memory `alerts_store` list for Postgres/TimescaleDB (structured
  events) + Elasticsearch/OpenSearch (fast search & correlation).

**ML**
- Replace/augment Isolation Forest with a per-user behavioral baseline
  (e.g., LSTM/Autoencoder sequence models) for true UEBA (User & Entity
  Behavior Analytics), and retrain on a schedule as behavior drifts.
- Add supervised fine-tuning once analysts start labeling true/false positives.

**Quantum-safe security**
- Replace the SHA3-512 hash chain with real NIST-standardized PQC primitives:
  **CRYSTALS-Kyber** for key exchange and **CRYSTALS-Dilithium** for digital
  signatures on each audit record (e.g., via `liboqs` / Open Quantum Safe).
- Extend PQC protection to credential vault encryption and inter-service auth.

**Response & integration**
- Wire `STEP_UP_AUTH` decisions into an MFA provider (Duo, Okta Verify).
- Wire `BLOCK_AND_ESCALATE` into SOAR playbooks (auto-suspend session,
  ticket in ServiceNow/Jira, alert to SOC via PagerDuty/Slack).

**Ops**
- Add auth (OAuth2/OIDC) to the API itself, containerize with Docker,
  deploy behind a load balancer, add observability (Prometheus/Grafana).

---

## Troubleshooting

**Risk Distribution chart is empty and the alert table never loads**
This was a bug in an earlier version: the dashboard loaded Chart.js from a
public CDN, and if that request was blocked (offline / restrictive wifi,
common on hackathon networks), it silently broke the rest of the page's
JavaScript too — so the KPI cards showed numbers but the chart and alert
table never rendered.

Fixed by:
1. Self-hosting Chart.js in `static/chart.umd.js` instead of loading it from
   a CDN, so the dashboard has no external dependency at runtime.
2. Making the dashboard's refresh logic fault-tolerant: KPIs, the chart, and
   the alerts table now each load independently, so a failure in one can
   never block the others.

If you ever see this again, open your browser's dev console (F12) — any
JS error there is the actual cause, and now it'll be isolated to just the
one broken widget instead of freezing the whole page.
