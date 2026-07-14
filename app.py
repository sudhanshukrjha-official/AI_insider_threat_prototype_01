"""
app.py
------
FastAPI backend for the Insider Threat / Privileged Access Misuse prototype.

Wires together:
  - ml_engine  : hybrid detection engine (ML + UEBA + rules + audit chain)
  - db         : SQLite persistence (events, users, audit chain, notifications)
  - auth       : JWT login + role-based demo accounts, protects the API
  - notifier   : email + SMS alerting on BLOCK_AND_ESCALATE (graceful)
  - chatbot    : NVIDIA-powered AI help assistant with live context

Run with:
    uvicorn app:app --reload --port 8000
Then open http://localhost:8000 (redirects to /login.html if not signed in).
"""

from typing import Optional

from dotenv import load_dotenv

load_dotenv()  # load .env before anything reads os.environ

from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import auth
import chatbot
import db
import notifier
from auth import get_current_user
from ml_engine import (
    InsiderThreatEngine,
    generate_event,
    generate_training_dataset,
    geo_risk_score,
)

app = FastAPI(title="Insider Threat Detection Prototype", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # prototype only — restrict in production
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# Startup: persistence + engine + (first-boot) demo data / (re-boot) rehydrate.
# ---------------------------------------------------------------------------
engine = InsiderThreatEngine()  # reads AUDIT_HMAC_KEY from env


def _ingest(event: dict) -> dict:
    """Score one event, persist it + its audit record, and (if high risk) alert."""
    result = engine.score_event(event)
    db.insert_event(result)
    db.insert_audit(engine.audit_chain[-1])
    notification = None
    if result["decision"] == "BLOCK_AND_ESCALATE":
        notification = notifier.send_alert(result)
    return {**result, "notification": notification}


def _seed_demo_events() -> None:
    """Repeatable, story-telling demo data: named users with their own baselines,
    plus a few scripted insider-threat scenarios."""
    personas = [
        ("alice.admin", "admin"), ("dave.ops", "admin"),
        ("bob.dba", "employee"), ("carol.dev", "employee"), ("erin.hr", "employee"),
    ]
    for uid, role in personas:                     # normal history -> warm baselines
        for _ in range(12):
            _ingest(generate_event(user_id=uid, role=role))
    for _ in range(20):                            # ambient background traffic
        _ingest(generate_event())

    # Scripted threats (no live alert during seeding — only on live simulate/ingest).
    scripted = [
        generate_event(user_id="dmitri.contractor", role="contractor", anomaly="blatant"),
        generate_event(user_id="acme.vendor", role="vendor", anomaly="blatant"),
        generate_event(user_id="alice.admin", role="admin", anomaly="subtle"),
    ]
    for ev in scripted:
        result = engine.score_event(ev)
        db.insert_event(result)
        db.insert_audit(engine.audit_chain[-1])


@app.on_event("startup")
def startup() -> None:
    db.init_db()
    auth.seed_users()
    engine.train(generate_training_dataset(n=2000))

    if db.count_events() == 0:
        _seed_demo_events()
    else:
        # Rehydrate behavioural baselines + audit chain from persisted data.
        events = db.all_events_ordered()
        engine.warm_baseline_from_events(events)
        engine.restore_audit_chain(db.get_audit_chain())


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------
class LoginRequest(BaseModel):
    username: str
    password: str


class SimulateRequest(BaseModel):
    user_id: Optional[str] = None
    role: Optional[str] = None
    force_anomalous: bool = False


class ChatRequest(BaseModel):
    message: str


# ---------------------------------------------------------------------------
# Public endpoints
# ---------------------------------------------------------------------------
@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.post("/api/auth/login")
def login(req: LoginRequest):
    user = auth.authenticate(req.username, req.password)
    if not user:
        raise HTTPException(401, "Invalid username or password")
    token = auth.create_access_token(user["username"], user["role"])
    return {
        "access_token": token,
        "token_type": "bearer",
        "role": user["role"],
        "display_name": user["display_name"],
    }


# ---------------------------------------------------------------------------
# Protected endpoints (require a valid Bearer token)
# ---------------------------------------------------------------------------
@app.get("/api/dashboard/stats")
def dashboard_stats(user: dict = Depends(get_current_user)):
    stats = db.dashboard_counts()
    stats["audit_chain_length"] = len(engine.audit_chain)
    stats["audit_chain_valid"] = engine.verify_audit_chain()
    return stats


@app.get("/api/alerts")
def get_alerts(limit: int = 100, user: dict = Depends(get_current_user)):
    return db.get_alerts(limit)


@app.get("/api/users/{user_id}/timeline")
def user_timeline(user_id: str, user: dict = Depends(get_current_user)):
    return db.get_timeline(user_id)


@app.post("/api/simulate/event")
def simulate_event(req: SimulateRequest, user: dict = Depends(get_current_user)):
    """Generate + score a SYNTHETIC event (demo). For real telemetry use /api/ingest."""
    ev = generate_event(user_id=req.user_id, role=req.role, force_anomalous=req.force_anomalous)
    return _ingest(ev)


@app.post("/api/ingest")
def ingest_event(event: dict, user: dict = Depends(get_current_user)):
    """Score one REAL privileged-access event from a telemetry pipeline.
    See README §10 for the field schema."""
    if "geo_risk" not in event and "geo_location" in event:
        try:
            event["geo_risk"] = geo_risk_score(event["geo_location"])
        except KeyError:
            raise HTTPException(422, "Invalid geo_location")
    required = {
        "user_id", "role", "action", "timestamp", "hour_of_day", "resource_sensitivity",
        "data_volume_mb", "is_privileged", "geo_risk", "device_trust_score",
        "failed_attempts", "session_duration_min",
    }
    missing = required - event.keys()
    if missing:
        raise HTTPException(422, f"Missing fields: {sorted(missing)}")
    return _ingest(event)


@app.get("/api/audit/verify")
def audit_verify(user: dict = Depends(get_current_user)):
    return {"valid": engine.verify_audit_chain(), "chain_length": len(engine.audit_chain)}


@app.get("/api/notifications")
def get_notifications(limit: int = 50, user: dict = Depends(get_current_user)):
    return db.get_notifications(limit)


@app.post("/api/chat")
def chat(req: ChatRequest, user: dict = Depends(get_current_user)):
    return chatbot.answer(req.message)


# Serve the dashboard + login page (static/). Client-side JS gates on the token.
app.mount("/", StaticFiles(directory="static", html=True), name="static")
