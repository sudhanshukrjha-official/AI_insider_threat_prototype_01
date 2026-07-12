"""
ml_engine.py
------------
Core intelligence for the Insider Threat / Privileged Access Misuse prototype.

Contains:
  1. Synthetic privileged-access event generator (stand-in for real IAM /
     PAM / SIEM telemetry such as CyberArk, Okta, Active Directory logs).
  2. Behavioral anomaly detection using Isolation Forest (unsupervised ML).
  3. Rule-based risk augmentation (explainable "why" signals).
  4. Risk-based access control decisioning (Allow / Step-Up Auth / Block).
  5. A tamper-evident, hash-chained audit log using SHA3-512.

     NOTE ON "QUANTUM-PROOF CRYPTOGRAPHY" (QPC):
     SHA3-512 is used here to produce a tamper-evident hash chain for audit
     records. Hash-based constructions like this are generally considered
     resilient to Grover's-algorithm-style quantum speedups (at a reduced
     effective security level), which is why they're used as a lightweight
     stand-in in this prototype. They are NOT a full post-quantum public-key
     scheme. For a production system, replace this with real NIST PQC
     primitives (e.g., CRYSTALS-Kyber for key exchange / CRYSTALS-Dilithium
     for digital signatures) via a library such as `liboqs` / `pqcrypto`,
     so that audit records are both tamper-evident AND cryptographically
     signed by a specific, non-repudiable identity.
"""

import hashlib
import random
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

ROLES = ["employee", "contractor", "vendor", "admin"]
ACTIONS = ["login", "file_access", "download", "permission_change", "database_query", "config_change"]
GEO_OPTIONS = ["normal", "foreign_low_risk", "foreign_high_risk"]

FEATURE_COLUMNS = [
    "hour_of_day",
    "resource_sensitivity",
    "data_volume_mb",
    "is_privileged",
    "geo_risk",
    "device_trust_score",
    "failed_attempts",
    "session_duration_min",
]


def geo_risk_score(geo: str) -> int:
    return {"normal": 0, "foreign_low_risk": 1, "foreign_high_risk": 2}[geo]


def generate_event(user_id: str | None = None, role: str | None = None, force_anomalous: bool = False) -> dict:
    """Generate one synthetic privileged-access event.

    In production this function is replaced by a real ingestion pipeline
    pulling from PAM tools (CyberArk, BeyondTrust), IAM/SSO (Okta, Azure AD),
    and endpoint/SIEM telemetry (Splunk, Elastic, Sentinel).
    """
    user_id = user_id or f"U{random.randint(1000, 1050)}"
    role = role or random.choice(ROLES)
    is_privileged = 1 if role in ("admin", "vendor") or random.random() < 0.2 else 0

    if force_anomalous:
        hour = random.choice([0, 1, 2, 3, 4, 23])
        resource_sensitivity = random.randint(4, 5)
        data_volume_mb = random.uniform(500, 5000)
        geo = random.choice(["foreign_high_risk", "foreign_low_risk"])
        device_trust_score = random.uniform(0.0, 0.3)
        failed_attempts = random.randint(3, 8)
        session_duration_min = random.uniform(1, 15)
        action = random.choice(["download", "permission_change", "config_change", "database_query"])
    else:
        hour = random.choice(list(range(8, 19)))
        if random.random() < 0.05:
            hour = random.randint(0, 23)
        resource_sensitivity = random.randint(1, 3)
        data_volume_mb = random.uniform(1, 200)
        geo = "normal" if random.random() < 0.95 else "foreign_low_risk"
        device_trust_score = random.uniform(0.6, 1.0)
        failed_attempts = random.choice([0, 0, 0, 0, 1])
        session_duration_min = random.uniform(5, 90)
        action = random.choice(ACTIONS)

    return {
        "user_id": user_id,
        "role": role,
        "timestamp": (datetime.utcnow() - timedelta(minutes=random.randint(0, 1440))).isoformat(),
        "action": action,
        "hour_of_day": hour,
        "resource_sensitivity": resource_sensitivity,
        "data_volume_mb": round(data_volume_mb, 2),
        "is_privileged": is_privileged,
        "geo_location": geo,
        "geo_risk": geo_risk_score(geo),
        "device_trust_score": round(device_trust_score, 2),
        "failed_attempts": failed_attempts,
        "session_duration_min": round(session_duration_min, 2),
    }


def generate_training_dataset(n: int = 2000, anomaly_ratio: float = 0.03) -> pd.DataFrame:
    """Builds a baseline dataset to teach the model what 'normal' looks like."""
    n_anom = int(n * anomaly_ratio)
    events = [generate_event() for _ in range(n - n_anom)]
    events += [generate_event(force_anomalous=True) for _ in range(n_anom)]
    random.shuffle(events)
    return pd.DataFrame(events)


class InsiderThreatEngine:
    """Hybrid ML + rules engine that scores privileged-access events for risk."""

    def __init__(self):
        self.model = IsolationForest(n_estimators=200, contamination=0.03, random_state=42)
        self.audit_chain: list[dict] = []
        self._last_hash = "0" * 128  # genesis hash

    def train(self, df: pd.DataFrame):
        self.model.fit(df[FEATURE_COLUMNS].values)

    def _rule_based_score(self, event: dict) -> tuple[int, list[str]]:
        reasons = []
        score = 0

        if event["hour_of_day"] in [0, 1, 2, 3, 4, 5, 23]:
            score += 10
            reasons.append("Off-hours access")

        if event["is_privileged"] and event["geo_risk"] == 2:
            score += 25
            reasons.append("Privileged access from high-risk foreign location")
        elif event["geo_risk"] == 1:
            score += 10
            reasons.append("Access from unfamiliar location")

        if event["is_privileged"] and event["action"] == "download" and event["data_volume_mb"] > 300:
            score += 25
            reasons.append("Large data volume downloaded by privileged account")

        if event["failed_attempts"] >= 3:
            score += 15
            reasons.append("Multiple failed authentication attempts")

        if event["action"] in ("config_change", "permission_change") and event["role"] != "admin":
            score += 20
            reasons.append("Sensitive configuration change by non-admin role")

        if event["device_trust_score"] < 0.4:
            score += 10
            reasons.append("Low device trust score")

        return min(score, 100), reasons

    def score_event(self, event: dict) -> dict:
        X = np.array([[event[c] for c in FEATURE_COLUMNS]])
        anomaly_raw = self.model.decision_function(X)[0]  # higher = more "normal"
        ml_anomaly_pct = max(0.0, min(100.0, (0.5 - anomaly_raw) * 150))

        rule_score, reasons = self._rule_based_score(event)
        total_risk = round(min(100, 0.6 * ml_anomaly_pct + 0.4 * rule_score), 1)

        if total_risk >= 60:
            decision = "BLOCK_AND_ESCALATE"
        elif total_risk >= 30:
            decision = "STEP_UP_AUTH"
        else:
            decision = "ALLOW"

        result = {
            **event,
            "ml_anomaly_score": round(ml_anomaly_pct, 1),
            "rule_score": rule_score,
            "risk_score": total_risk,
            "decision": decision,
            "reasons": reasons or ["No significant risk indicators"],
        }
        self._append_audit(result)
        return result

    # ---- Tamper-evident audit chain (see module docstring re: QPC) ----
    def _append_audit(self, record: dict):
        payload = f"{self._last_hash}{record['user_id']}{record['timestamp']}{record['risk_score']}"
        new_hash = hashlib.sha3_512(payload.encode()).hexdigest()
        self.audit_chain.append({
            "hash": new_hash,
            "prev_hash": self._last_hash,
            "user_id": record["user_id"],
            "risk_score": record["risk_score"],
            "timestamp": record["timestamp"],
        })
        self._last_hash = new_hash

    def verify_audit_chain(self) -> bool:
        prev = "0" * 128
        for entry in self.audit_chain:
            payload = f"{prev}{entry['user_id']}{entry['timestamp']}{entry['risk_score']}"
            expected = hashlib.sha3_512(payload.encode()).hexdigest()
            if expected != entry["hash"] or entry["prev_hash"] != prev:
                return False
            prev = entry["hash"]
        return True
