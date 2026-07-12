"""
app.py
------
FastAPI backend for the Insider Threat / Privileged Access Misuse prototype.

Run with:
    uvicorn app:app --reload --port 8000

Then open http://localhost:8000 in your browser.
"""

import random
from typing import Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from ml_engine import InsiderThreatEngine, generate_event, generate_training_dataset

app = FastAPI(title="Insider Threat Detection Prototype", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# In-memory store for the prototype. In production, swap this for a proper
# data layer: Postgres/TimescaleDB for structured events, Elasticsearch/OpenSearch
# for full-text + fast search, and a streaming layer (Kafka/Kinesis) feeding
# the ML engine in near real time.
# ---------------------------------------------------------------------------
engine = InsiderThreatEngine()
engine.train(generate_training_dataset(n=2000))

alerts_store: list[dict] = []
for _ in range(40):
    ev = generate_event(force_anomalous=random.random() < 0.15)
    alerts_store.append(engine.score_event(ev))


class SimulateRequest(BaseModel):
    user_id: Optional[str] = None
    role: Optional[str] = None
    force_anomalous: bool = False


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/dashboard/stats")
def dashboard_stats():
    total = len(alerts_store)
    high = sum(1 for a in alerts_store if a["decision"] == "BLOCK_AND_ESCALATE")
    medium = sum(1 for a in alerts_store if a["decision"] == "STEP_UP_AUTH")
    low = total - high - medium
    users = len(set(a["user_id"] for a in alerts_store))
    return {
        "total_events": total,
        "high_risk": high,
        "medium_risk": medium,
        "low_risk": low,
        "users_monitored": users,
        "audit_chain_length": len(engine.audit_chain),
        "audit_chain_valid": engine.verify_audit_chain(),
    }


@app.get("/api/alerts")
def get_alerts(limit: int = 100):
    return sorted(alerts_store, key=lambda x: x["risk_score"], reverse=True)[:limit]


@app.get("/api/users/{user_id}/timeline")
def user_timeline(user_id: str):
    return [a for a in alerts_store if a["user_id"] == user_id]


@app.post("/api/simulate/event")
def simulate_event(req: SimulateRequest):
    """Simulates a new privileged-access event arriving from telemetry,
    scores it, appends it to the tamper-evident audit chain, and returns
    the resulting risk decision. Wire this endpoint up to real PAM/IAM/SIEM
    webhooks or a Kafka consumer in production."""
    ev = generate_event(user_id=req.user_id, role=req.role, force_anomalous=req.force_anomalous)
    result = engine.score_event(ev)
    alerts_store.append(result)
    return result


@app.get("/api/audit/verify")
def audit_verify():
    return {"valid": engine.verify_audit_chain(), "chain_length": len(engine.audit_chain)}


# Serve the dashboard (static/index.html) at the root path.
app.mount("/", StaticFiles(directory="static", html=True), name="static")
