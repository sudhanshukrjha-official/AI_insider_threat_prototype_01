# Insider Threat Detection — Privileged Access Misuse Monitor

### Problem Statement 1: Privileged Access Misuse & Insider Threat Detection

A working prototype that detects misuse of privileged accounts in near-real-time
using a **hybrid detection engine** — calibrated unsupervised ML **+** per-user
behavioural analytics (UEBA) **+** an explainable rules engine — applies
**risk-based access control**, alerts a SOC over **email/SMS**, and secures every
decision in a **tamper-evident, HMAC-hash-chained audit log** with a quantum-safe
upgrade path. It ships with **login**, an **AI help chatbot** (NVIDIA), and
**SQLite persistence**.

> **Status: all core features implemented and verified end-to-end** — auth,
> detection engine, risk decisions, email+SMS alerting (graceful), NVIDIA chatbot,
> SQLite persistence, and the SOC dashboard. Runs fully with **zero credentials**
> (graceful mode) and lights up more as you fill in `.env`.

---

## Table of contents

1. [What it does](#1-what-it-does-mapped-to-the-brief)
2. [Tech stack](#2-tech-stack)
3. [Architecture & data flow](#3-architecture--data-flow)
4. [Project structure](#4-project-structure)
5. [How detection works](#5-how-detection-works)
6. [Measured performance](#6-measured-performance)
7. [Install & run](#7-install--run)
8. [Using the app](#8-using-the-app)
9. [API reference](#9-api-reference)
10. [**Feeding real data**](#10-feeding-real-data)
11. [What your organization must provide](#11-what-your-organization-must-provide-as-input)
12. [Configuration (.env)](#12-configuration-env)
13. [Security & audit integrity](#13-security--audit-integrity)
14. [Roadmap](#14-roadmap)
15. [Troubleshooting](#15-troubleshooting)

---

## 1. What it does (mapped to the brief)

| Expected outcome | How the prototype delivers it |
|---|---|
| Detects misuse of privileged accounts | Calibrated Isolation Forest + rules weighted toward admin/privileged actions |
| Identifies insider threats in real time | `/api/ingest` (real) / `/api/simulate/event` (demo) scores each event instantly |
| Uses AI-driven behavioural analysis | Unsupervised ML **plus per-user UEBA baselines** (abnormal *for this user*) |
| Enables risk-based access control | Every event → `ALLOW` / `STEP_UP_AUTH` / `BLOCK_AND_ESCALATE` |
| Protects critical administrative systems | Extra risk weight on config/permission changes and privileged accounts |
| Incorporates Quantum-Proof Cryptography | HMAC-**SHA3-512** hash-chained audit log (tamper-evident, PQC-signature-ready — §13) |
| Help section (AI chatbot) | NVIDIA NIM assistant that explains alerts using live dashboard context |
| Alerting (mail / SMS) | Email (SMTP) + SMS (Twilio) on high-risk events, graceful in-app fallback |
| Login | JWT auth with role-based demo accounts (SOC admin / analyst) |

---

## 2. Tech stack

| Layer | Technology | Why |
|---|---|---|
| Language | **Python 3.10+** | Modern typing; required minimum |
| API framework | **FastAPI** + **Uvicorn** (ASGI) | Async, auto OpenAPI docs, fast to demo |
| ML | **scikit-learn** `IsolationForest` | Unsupervised anomaly detection — no labelled attacks needed |
| Numerics | **NumPy**, **pandas** | Feature vectors, training frames, ECDF calibration |
| Behavioural analytics | Custom **Welford online mean/variance** | Streaming per-user baselines, O(1) memory/feature |
| Auth | **PyJWT** + stdlib **PBKDF2** | JWT tokens; salted password hashing (no heavy crypto dep) |
| Storage | **SQLite** (stdlib `sqlite3`) | Persists events, users, audit chain, notifications |
| Alerting | stdlib **smtplib** (email) + **Twilio** (SMS) | Both optional & independent |
| AI chatbot | **NVIDIA NIM** via the **OpenAI** SDK | NIM is OpenAI-compatible — point the SDK at NVIDIA's base URL |
| Crypto / audit | stdlib **`hashlib` (SHA3-512)** + **`hmac`** | Keyed, tamper-evident audit chain |
| Config | **python-dotenv** | Loads `.env` |
| Frontend | **Vanilla HTML/CSS/JS** + **Chart.js** (self-hosted) | Zero build step, no CDN dependency |

---

## 3. Architecture & data flow

```
 [PAM / IAM / SIEM telemetry]   ← simulated today; real connectors in prod
              │
              ▼
   /api/ingest (real)  ·  /api/simulate/event (demo)   ──[JWT auth]──
              │
              ▼
   ┌──────────────────────────────────────────────┐
   │              InsiderThreatEngine               │
   │  ① Isolation Forest (global) — ECDF-calibrated │
   │  ② Per-user UEBA baseline (z-score vs self)    │
   │  ③ Explainable rule engine                     │
   │   risk = soft-OR(0.6·ML, 0.5·rules, 0.4·base)  │  (capped at 100)
   │        <25 ALLOW · 25–70 STEP_UP · ≥70 BLOCK    │
   └──────────────────────────────────────────────┘
        │                    │                     │
        ▼                    ▼                     ▼
   SQLite (events)   HMAC-SHA3-512 audit    on BLOCK → notifier
        │                 chain (keyed)      (email + SMS, graceful)
        ▼
   FastAPI REST API ──► Web dashboard (login, KPIs, alerts, notifications, AI chat)
```

Supporting services: `auth.py` (JWT/login), `db.py` (persistence), `notifier.py`
(alerting), `chatbot.py` (NVIDIA help assistant).

---

## 4. Project structure

```
.
├── app.py            # FastAPI backend: endpoints, startup wiring, serves dashboard
├── ml_engine.py      # Detection core: generator, ML, UEBA, rules, scoring, audit chain
├── db.py             # SQLite persistence (users, events, audit_chain, notifications)
├── auth.py           # JWT login + PBKDF2 password hashing + role-based accounts
├── notifier.py       # Email (SMTP) + SMS (Twilio) alerting, graceful fallback
├── chatbot.py        # NVIDIA NIM help assistant with live dashboard context
├── static/
│   ├── index.html    # SOC dashboard (KPIs, chart, alerts, notifications, AI chat)
│   ├── login.html    # Login screen
│   └── chart.umd.js  # Self-hosted Chart.js (no CDN)
├── .env.example      # All configuration, documented (copy to .env)
├── requirements.txt
└── README.md
```

---

## 5. How detection works

Three independent signals are fused, so no single weakness is fatal:

**① Calibrated ML anomaly score (weight 0.6).** An Isolation Forest learns
"normal" across 8 features; its raw score is mapped to 0–100 via the **empirical
distribution of the training data** (median → ~0, 1st-percentile tail → ~100),
which keeps normal traffic near 0 instead of a false-positive floor.

**② Per-user UEBA baseline (weight 0.4).** Each user accumulates an online
mean/variance (Welford) for hour-of-day, data volume, session duration, and
resource sensitivity. A new event is z-scored against **that user's own history**,
so "an admin pulling 900 MB at 3am when they normally pull 20 MB at noon" scores
high even if unremarkable globally. Needs `MIN_BASELINE_HISTORY` (6) events first.

**③ Explainable rule engine (weight 0.5).** Human-readable signals (off-hours,
high-risk geo, large privileged download, failed-auth bursts, non-admin config
changes, low device trust) give the *"why"* behind every score.

**Fusion — soft-OR.** `risk = min(100, 0.6·ML + 0.5·rule + 0.4·baseline)`. The
weights deliberately sum to >1 and the total is capped at 100, so strong signals
*stack* instead of averaging out — a multi-signal attack reaches BLOCK on its own,
while one strong signal still reaches STEP_UP.

| Risk score | Decision | Meaning |
|---|---|---|
| `< 25` | `ALLOW` | Proceed normally |
| `25 – 70` | `STEP_UP_AUTH` | Low-friction re-auth / MFA challenge |
| `≥ 70` | `BLOCK_AND_ESCALATE` | Block session, escalate to SOC, fire alerts |

Weights/thresholds are constants at the top of `InsiderThreatEngine` and were
chosen from a measured sweep (§6).

---

## 6. Measured performance

Reproducible any time with:

```python
from ml_engine import InsiderThreatEngine, generate_training_dataset
e = InsiderThreatEngine(); e.train(generate_training_dataset(2000))
print(e.evaluate())   # builds a user population w/ baselines, then tests
```

Representative held-out results (per-user baselines, mixed normal/subtle/blatant):

| Metric | Value | Notes |
|---|---|---|
| ROC-AUC | **0.945** | Tested against *subtle* threats, not just obvious ones |
| PR-AUC | **0.974** | |
| False-positive rate (normal) | **~5%** | Only a low-friction STEP_UP, never a block |
| Recall — blatant threats | **100%** | Multi-signal attacks always caught & blocked |
| Recall — subtle "low & slow" | **~53%** | Hard by design; §14 roadmap targets higher |

> ⚠️ These numbers are on **synthetic data** — they validate that the architecture
> is calibrated and behaves correctly, they are **not** a production accuracy
> claim. Retrain and re-measure on your own telemetry.

---

## 7. Install & run

**Prerequisites:** Python 3.10+ and pip.

```bash
cd AI_insider_threat_prototype_01

python3 -m venv venv
source venv/bin/activate           # Windows: venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env               # optional — the app runs without it too
# generate a stable audit key + JWT secret and paste them into .env:
python3 -c "import secrets; print('AUDIT_HMAC_KEY=' + secrets.token_hex(32))"
python3 -c "import secrets; print('JWT_SECRET=' + secrets.token_hex(32))"

uvicorn app:app --reload --port 8000
```

Open **http://localhost:8000** → you'll be sent to the login screen.

**Demo accounts** (seeded on first boot):

| Role | Username | Password |
|---|---|---|
| SOC Administrator | `admin` | `admin123` |
| Security Analyst | `analyst` | `analyst123` |

On first boot the app seeds ~83 story-telling demo events (named users with
baselines + scripted threats). Swagger UI: **http://localhost:8000/docs**.

---

## 8. Using the app

- **Login** with a demo account; your role/name appear in the header, "Sign out" clears the session.
- **KPI cards** — total events, blocked/escalated, step-up, allowed, users monitored.
- **Risk distribution** doughnut chart.
- **Simulate live telemetry** — *Normal* (→ mostly ALLOW) / *Suspicious* (→
  BLOCK_AND_ESCALATE, fires an alert).
- **Alert Notifications** panel — every dispatched high-risk alert, tagged `SENT`
  (real email/SMS) or `SIMULATED` (no creds configured → in-app fallback).
- **Live alerts table** — every event ranked by risk with ML / Rule / UEBA
  sub-scores and the explainable reasons.
- **Ask AI** (floating 💬) — help questions and live alert explanations, powered
  by NVIDIA (or a clear offline message if `NVIDIA_API_KEY` is unset).
- **Audit badge** — live integrity status; turns red if any record is tampered with.

---

## 9. API reference

All `/api/*` routes except `/api/health` and `/api/auth/login` require a
`Authorization: Bearer <token>` header (obtain the token from login).

| Method | Endpoint | Auth | Purpose |
|---|---|---|---|
| GET | `/api/health` | — | Liveness check |
| POST | `/api/auth/login` | — | `{username, password}` → JWT + role |
| GET | `/api/dashboard/stats` | ✓ | KPI summary + audit-chain status |
| GET | `/api/alerts?limit=100` | ✓ | Scored events, ranked by risk |
| GET | `/api/users/{user_id}/timeline` | ✓ | Event history for one user |
| POST | `/api/simulate/event` | ✓ | **Demo:** generate + score a synthetic event |
| POST | `/api/ingest` | ✓ | **Real:** score one event from your telemetry (§10) |
| GET | `/api/notifications?limit=50` | ✓ | Dispatched alert log |
| POST | `/api/chat` | ✓ | `{message}` → AI assistant reply |
| GET | `/api/audit/verify` | ✓ | Verify hash-chain integrity |

---

## 10. Feeding real data

The scoring core is telemetry-agnostic and there is a **built-in ingestion
endpoint**: `POST /api/ingest` accepts a full event dict, scores it through
ML+UEBA+rules, persists it, updates the audit chain, and (if high risk) alerts.

### 10.1 Event schema

| Field | Type | Range / values | Where it comes from in a real org |
|---|---|---|---|
| `user_id` | str | e.g. `"U1042"` | IAM/SSO identity (Okta, Azure AD) |
| `role` | str | `employee` \| `contractor` \| `vendor` \| `admin` | HR / IAM entitlements |
| `timestamp` | str | ISO-8601 UTC, e.g. `"2026-07-13T02:14:33+00:00"` | Source log event time |
| `action` | str | `login`,`file_access`,`download`,`permission_change`,`database_query`,`config_change` | PAM / SIEM logs |
| `hour_of_day` | int | `0–23` | Derived from `timestamp` |
| `resource_sensitivity` | int | `1` (public) – `5` (crown-jewel) | Data-classification / asset inventory |
| `data_volume_mb` | float | `≥ 0` | DLP / proxy / egress logs |
| `is_privileged` | int | `0` or `1` | PAM — was a privileged credential used |
| `geo_location` | str | `normal` \| `foreign_low_risk` \| `foreign_high_risk` | GeoIP / VPN / conditional access |
| `geo_risk` | int | `0`/`1`/`2` | Optional — derived from `geo_location` if omitted |
| `device_trust_score` | float | `0.0–1.0` | EDR/MDM posture (Intune, CrowdStrike, Jamf) |
| `failed_attempts` | int | `≥ 0` | Auth logs |
| `session_duration_min` | float | `≥ 0` | PAM/VPN session records |

### 10.2 Send a real event

```bash
TOKEN=$(curl -s localhost:8000/api/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"admin123"}' | python3 -c "import sys,json;print(json.load(sys.stdin)['access_token'])")

curl -X POST localhost:8000/api/ingest -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{
  "user_id": "U1042", "role": "contractor", "action": "download",
  "timestamp": "2026-07-13T02:14:33+00:00", "hour_of_day": 2,
  "resource_sensitivity": 5, "data_volume_mb": 812.4, "is_privileged": 1,
  "geo_location": "foreign_high_risk", "device_trust_score": 0.18,
  "failed_attempts": 4, "session_duration_min": 6.5 }'
```

(`geo_risk` is derived from `geo_location` automatically; missing required fields → HTTP 422.)

### 10.3 Wiring up a real pipeline

- **Replace the generator.** `generate_event()` in `ml_engine.py` is the only
  synthetic piece. Write connectors pulling from PAM (CyberArk, BeyondTrust),
  IAM/SSO (Okta, Azure AD), and SIEM (Splunk, Elastic, Sentinel), normalise each
  event to §10.1, and POST it to `/api/ingest` (or call `engine.score_event`
  in-process).
- **Stream at scale.** For production throughput, feed events through
  Kafka/Kinesis and run the engine as a consumer instead of per-request REST.
- **Feature mapping is the real work** — most effort is ETL mapping raw logs to
  the 13 fields. Keep it consistent between training and scoring.

### 10.4 Train on YOUR baseline (recommended)

The model should learn *your* normal, not the synthetic default. Replace the
startup call `engine.train(generate_training_dataset(...))` in `app.py` with a
DataFrame of your historical, mostly-benign events (schema as §10.1):

```python
import pandas as pd
history = pd.read_parquet("my_org_events.parquet")
engine.train(history)   # calibrates ML + warms per-user baselines
```

The more per-user history you provide, the stronger the UEBA layer. Persisted
events are automatically replayed to warm baselines on restart.

---

## 11. What your organization must provide as input

- **Identity & access data** — user directory (employees, contractors, vendors,
  admins), roles, entitlements, and a privileged-account inventory (IAM/SSO + PAM).
- **Asset inventory** with sensitivity classification (drives `resource_sensitivity`).
- **Telemetry feeds** — auth logs, PAM session logs, DLP/file-access, SIEM events,
  VPN/GeoIP, and device trust/posture scores (EDR/MDM).
- **Policy config** — risk thresholds, off-hours window, high-risk geographies.
- **Historical baseline data** — mostly-benign events to train + warm baselines.
- **Notification recipients** — SOC email distro (`ALERT_EMAIL_TO`) and on-call
  phone numbers (`ALERT_SMS_TO`).
- **Integration credentials** — see §12.

---

## 12. Configuration (.env)

Copy `.env.example` → `.env`. Everything is optional; each block enables a feature.

| Variable | Enables | Notes |
|---|---|---|
| `AUDIT_HMAC_KEY` | Stable audit chain | Set a fixed secret so the chain verifies across restarts |
| `JWT_SECRET` | Login token signing | Use a long random value in real use |
| `NVIDIA_API_KEY` | AI chatbot | Create at build.nvidia.com/settings/api-keys |
| `NVIDIA_MODEL` | Chatbot model | Default `meta/llama-3.3-70b-instruct` |
| `SMTP_HOST/PORT/USER/PASS/FROM`, `ALERT_EMAIL_TO` | Email alerts | Gmail: host `smtp.gmail.com` + App Password |
| `TWILIO_ACCOUNT_SID/AUTH_TOKEN/FROM`, `ALERT_SMS_TO` | SMS alerts | Trial accounts work for demos |
| `DB_PATH` | SQLite location | Defaults to `insider_threat.db` |

With none set, the app runs in graceful mode: login works (demo accounts), alerts
are recorded as `SIMULATED`, and the chatbot returns an offline message.

---

## 13. Security & audit integrity

- **Authenticated API.** All data/action endpoints require a JWT (§9). Passwords
  are stored as salted PBKDF2-SHA256 hashes.
- **Keyed, tamper-evident audit chain.** Each decision record is serialised
  canonically (the *whole* record) and chained with **HMAC-SHA3-512** keyed by
  `AUDIT_HMAC_KEY`. Altering any field breaks the record digest; an attacker can't
  silently re-chain forward without the secret key. Verified by `verify_audit_chain()`.
- **Quantum-safe posture.** SHA3-512 resists Grover-style speedups (reduced but
  strong effective level). This is tamper-*evident* and integrity-keyed — not yet a
  non-repudiable signature. Production upgrade: sign each record with a NIST PQC
  scheme (**CRYSTALS-Dilithium**) via `liboqs`/`pqcrypto`; add **CRYSTALS-Kyber**
  key exchange for transport and credential-vault encryption.
- **Prototype caveats:** CORS is open (`*`) and the demo passwords are weak —
  change both before any real deployment. The dashboard is a public static page
  gated client-side; the *API* is what enforces auth.

---

## 14. Roadmap

Detection-quality improvements (to lift subtle-threat recall beyond ~53%):

- Sequence models (LSTM / autoencoder) for temporal behaviour.
- Peer-group baselines (compare a user to their role cohort).
- Analyst feedback loop → supervised fine-tuning on labelled true/false positives.
- Concept-drift monitoring + scheduled retraining.

Productionisation: Postgres/TimescaleDB + OpenSearch, Kafka ingestion, container
deploy, MFA/SOAR integration for STEP_UP/BLOCK actions, and PQC signatures (§13).

---

## 15. Troubleshooting

**Redirected to login repeatedly / "Session expired".** The JWT expired (8h) or
`JWT_SECRET` changed between restarts — sign in again; set a stable `JWT_SECRET`.

**Audit chain shows invalid after a restart.** Set a stable `AUDIT_HMAC_KEY`
(§12) — otherwise a fresh random key is generated each boot.

**Chatbot says it's offline.** Set `NVIDIA_API_KEY` in `.env` and restart.

**Alerts show `SIMULATED` not `SENT`.** No SMTP/Twilio creds configured — that's
the graceful fallback. Fill in the relevant `.env` block for real delivery.

**Risk chart empty / table blank.** Chart.js is self-hosted; the dashboard loads
KPIs, chart, and table independently, so one failing widget can't freeze the page.
Open the browser dev console (F12) — the isolated error there is the cause.

**`ModuleNotFoundError`.** Activate your virtualenv and `pip install -r requirements.txt`.
