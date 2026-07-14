"""
ml_engine.py
------------
Core intelligence for the Insider Threat / Privileged Access Misuse prototype.

Architecture (hybrid, defense-in-depth):
  1. Synthetic privileged-access event generator (stand-in for real IAM /
     PAM / SIEM telemetry such as CyberArk, Okta, Active Directory logs).
     Generates NORMAL, SUBTLE-anomalous ("low and slow"), and BLATANT-anomalous
     events so detection is tested against realistic, overlapping behaviour —
     not just events that trip every alarm at once.
  2. Global behavioural anomaly detection — Isolation Forest (unsupervised ML),
     with scores CALIBRATED against the empirical distribution of "normal" so a
     typical legitimate event scores ~0, not a false-positive-inducing floor.
  3. Per-user behavioural baseline (lightweight UEBA) — each user is compared to
     *their own* rolling history (Welford online mean/variance -> z-score), so we
     detect "abnormal for THIS person", not just "abnormal globally".
  4. Rule-based risk augmentation (explainable "why" signals).
  5. Risk-based access-control decisioning (Allow / Step-Up Auth / Block).
  6. A tamper-evident, HMAC-hash-chained audit log using SHA3-512.

     NOTE ON AUDIT INTEGRITY + "QUANTUM-PROOF CRYPTOGRAPHY" (QPC):
     The audit chain hashes a canonical serialization of the ENTIRE decision
     record (not just a few fields) and chains records with a keyed
     HMAC-SHA3-512. The key (AUDIT_HMAC_KEY) means an attacker who tampers with a
     past record CANNOT silently recompute the chain forward without the secret —
     which a plain unkeyed hash chain allows. SHA3-512 is chosen because hash
     constructions remain robust against Grover-style quantum speedups (at a
     reduced but still strong effective security level).
     This is tamper-EVIDENT and integrity-keyed, but it is NOT yet a
     non-repudiable public-key signature. For production, sign each record with a
     NIST PQC signature scheme (CRYSTALS-Dilithium) via `liboqs` / `pqcrypto`,
     so records are attributable to a specific signer and verifiable by third
     parties without sharing the secret.
"""

import hashlib
import hmac
import json
import math
import os
import random
from datetime import datetime, timedelta, timezone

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

# Continuous features used for the per-user behavioural baseline (UEBA layer).
BASELINE_FEATURES = ["hour_of_day", "data_volume_mb", "session_duration_min", "resource_sensitivity"]
MIN_BASELINE_HISTORY = 6  # need a few events before a user's baseline is meaningful


def geo_risk_score(geo: str) -> int:
    return {"normal": 0, "foreign_low_risk": 1, "foreign_high_risk": 2}[geo]


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def generate_event(
    user_id: str | None = None,
    role: str | None = None,
    force_anomalous: bool = False,
    anomaly: str | None = None,
) -> dict:
    """Generate one synthetic privileged-access event.

    anomaly:
      - None      -> normal activity
      - "subtle"  -> "low and slow": only ONE or TWO signals are off, the rest
                     look normal. This is what real insider threats look like.
      - "blatant" -> many signals fire at once (easy to catch).
    `force_anomalous=True` is kept for backwards-compatibility and maps to
    "blatant".

    In production this function is replaced by a real ingestion pipeline pulling
    from PAM tools (CyberArk, BeyondTrust), IAM/SSO (Okta, Azure AD), and
    endpoint/SIEM telemetry (Splunk, Elastic, Sentinel).
    """
    if force_anomalous and anomaly is None:
        anomaly = "blatant"

    user_id = user_id or f"U{random.randint(1000, 1050)}"
    role = role or random.choice(ROLES)
    is_privileged = 1 if role in ("admin", "vendor") or random.random() < 0.2 else 0

    # --- baseline "normal" draw -------------------------------------------
    hour = random.choice(list(range(8, 19)))
    resource_sensitivity = random.randint(1, 3)
    data_volume_mb = random.uniform(1, 200)
    geo = "normal" if random.random() < 0.95 else "foreign_low_risk"
    device_trust_score = random.uniform(0.6, 1.0)
    failed_attempts = random.choice([0, 0, 0, 0, 1])
    session_duration_min = random.uniform(5, 90)
    action = random.choice(ACTIONS)

    if anomaly == "blatant":
        hour = random.choice([0, 1, 2, 3, 4, 23])
        resource_sensitivity = random.randint(4, 5)
        data_volume_mb = random.uniform(500, 5000)
        geo = random.choice(["foreign_high_risk", "foreign_low_risk"])
        device_trust_score = random.uniform(0.0, 0.3)
        failed_attempts = random.randint(3, 8)
        session_duration_min = random.uniform(1, 15)
        action = random.choice(["download", "permission_change", "config_change", "database_query"])
    elif anomaly == "subtle":
        # Flip only 1-2 signals a moderate amount; everything else stays normal.
        for signal in random.sample(
            ["hour", "volume", "geo", "sensitivity", "trust", "failed"], k=random.randint(1, 2)
        ):
            if signal == "hour":
                hour = random.choice([6, 7, 19, 20, 21, 22])
            elif signal == "volume":
                data_volume_mb = random.uniform(250, 600)
                action = random.choice(["download", "database_query"])
            elif signal == "geo":
                geo = "foreign_low_risk"
            elif signal == "sensitivity":
                resource_sensitivity = 4
            elif signal == "trust":
                device_trust_score = random.uniform(0.35, 0.55)
            elif signal == "failed":
                failed_attempts = 2

    return {
        "user_id": user_id,
        "role": role,
        "timestamp": (_now_utc() - timedelta(minutes=random.randint(0, 1440))).isoformat(),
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
    """Baseline dataset teaching the model what 'normal' looks like.

    Training is unsupervised: it is dominated by normal behaviour with a small
    contamination of blatant anomalies (matching the model's `contamination`),
    which is the standard Isolation Forest setup.
    """
    n_anom = int(n * anomaly_ratio)
    events = [generate_event() for _ in range(n - n_anom)]
    events += [generate_event(anomaly="blatant") for _ in range(n_anom)]
    random.shuffle(events)
    return pd.DataFrame(events)


class _RunningStat:
    """Welford online mean/variance for one (user, feature)."""

    __slots__ = ("n", "mean", "m2")

    def __init__(self):
        self.n = 0
        self.mean = 0.0
        self.m2 = 0.0

    def zscore(self, x: float) -> float:
        if self.n < MIN_BASELINE_HISTORY:
            return 0.0
        var = self.m2 / (self.n - 1) if self.n > 1 else 0.0
        std = math.sqrt(var)
        if std < 1e-9:
            return 0.0
        return abs(x - self.mean) / std

    def update(self, x: float):
        self.n += 1
        delta = x - self.mean
        self.mean += delta / self.n
        self.m2 += delta * (x - self.mean)


class InsiderThreatEngine:
    """Hybrid ML + per-user UEBA + rules engine that scores events for risk."""

    # Soft-OR fusion: weights intentionally sum to > 1 and the total is capped at
    # 100 (see score_event), so strong signals STACK rather than dilute each other
    # the way a strict weighted average would. This lets a multi-signal "blatant"
    # event reach BLOCK on its own, while a single strong signal (e.g. a large
    # per-user deviation) still reaches STEP_UP.
    W_ML, W_RULE, W_BASELINE = 0.6, 0.5, 0.4
    # STEP_UP is a low-friction re-auth challenge, set low enough to catch "low and
    # slow" subtle deviations (~53% recall @ ~6% false positives, measured with
    # per-user baselines). BLOCK stays high-confidence (multi-signal attacks).
    T_STEP_UP, T_BLOCK = 25.0, 70.0

    def __init__(self, hmac_key: str | None = None):
        self.model = IsolationForest(n_estimators=200, contamination=0.03, random_state=42)
        self.audit_chain: list[dict] = []
        self._last_hash = "0" * 128  # genesis hash
        # Keyed audit integrity: without this secret, a tampered record cannot be
        # silently re-chained. Persist AUDIT_HMAC_KEY in the environment so the
        # chain stays verifiable across restarts.
        self._hmac_key = (hmac_key or os.getenv("AUDIT_HMAC_KEY") or hashlib.sha3_512(
            str(random.getrandbits(512)).encode()).hexdigest()).encode()
        # ECDF calibration anchors (populated by train()).
        self._score_median: float | None = None
        self._score_low: float | None = None
        # Per-user baselines: {user_id: {feature: _RunningStat}}
        self._baselines: dict[str, dict[str, _RunningStat]] = {}

    # ------------------------------------------------------------------ train
    def train(self, df: pd.DataFrame):
        X = df[FEATURE_COLUMNS].values
        self.model.fit(X)
        # Calibrate the anomaly->percentage mapping against the training
        # distribution's own scores. score_samples: higher = more normal.
        train_scores = self.model.score_samples(X)
        self._score_median = float(np.median(train_scores))
        self._score_low = float(np.percentile(train_scores, 1))
        # Warm per-user baselines from the training data.
        for _, row in df.iterrows():
            self._update_baseline(row["user_id"], row)

    # ---------------------------------------------------- calibrated ML score
    def _ml_score(self, X: np.ndarray) -> float:
        """Map an Isolation Forest score to 0-100 using the training ECDF.

        A typical normal event (>= training median) scores ~0. Only events in
        the anomalous lower tail ramp up toward 100. This removes the arbitrary
        floor that previously flagged the majority of legitimate traffic.
        """
        s = float(self.model.score_samples(X)[0])
        if self._score_median is None:  # not trained yet
            return 0.0
        span = self._score_median - self._score_low
        if span < 1e-9:
            return 0.0
        frac = (self._score_median - s) / span
        return round(max(0.0, min(1.0, frac)) * 100.0, 1)

    # -------------------------------------------------- per-user UEBA baseline
    def _baseline_score(self, event: dict) -> tuple[float, list[str]]:
        stats = self._baselines.get(event["user_id"])
        if not stats:
            return 0.0, []
        max_z, worst = 0.0, None
        for feat in BASELINE_FEATURES:
            z = stats[feat].zscore(float(event[feat]))
            if z > max_z:
                max_z, worst = z, feat
        # z<=2 -> 0; z=6 -> 100 (linear ramp in between).
        pct = round(max(0.0, min(100.0, (max_z - 2.0) * 25.0)), 1)
        reasons = []
        if pct > 0 and worst is not None:
            reasons.append(
                f"Deviates from {event['user_id']}'s own baseline "
                f"({worst.replace('_', ' ')}, z={max_z:.1f})"
            )
        return pct, reasons

    def _update_baseline(self, user_id: str, event) -> None:
        stats = self._baselines.setdefault(
            user_id, {f: _RunningStat() for f in BASELINE_FEATURES}
        )
        for feat in BASELINE_FEATURES:
            stats[feat].update(float(event[feat]))

    # ------------------------------------------------------ explainable rules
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

    # --------------------------------------------------------------- scoring
    def score_event(self, event: dict) -> dict:
        X = np.array([[event[c] for c in FEATURE_COLUMNS]])

        ml_anomaly_pct = self._ml_score(X)
        rule_score, rule_reasons = self._rule_based_score(event)
        baseline_pct, baseline_reasons = self._baseline_score(event)

        total_risk = round(
            min(100.0, self.W_ML * ml_anomaly_pct + self.W_RULE * rule_score + self.W_BASELINE * baseline_pct),
            1,
        )

        if total_risk >= self.T_BLOCK:
            decision = "BLOCK_AND_ESCALATE"
        elif total_risk >= self.T_STEP_UP:
            decision = "STEP_UP_AUTH"
        else:
            decision = "ALLOW"

        reasons = rule_reasons + baseline_reasons
        result = {
            **event,
            "ml_anomaly_score": ml_anomaly_pct,
            "rule_score": rule_score,
            "baseline_score": baseline_pct,
            "risk_score": total_risk,
            "decision": decision,
            "reasons": reasons or ["No significant risk indicators"],
        }

        # Learn this user's behaviour AFTER scoring, so an event cannot mask its
        # own deviation from the baseline.
        self._update_baseline(event["user_id"], event)
        self._append_audit(result)
        return result

    # -------------- Tamper-evident, keyed audit chain (see module docstring) --
    @staticmethod
    def _canonical(record: dict) -> str:
        """Deterministic serialization of the FULL decision record, so any
        altered field (action, volume, decision, reasons, ...) breaks the chain."""
        return json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)

    def _mac(self, prev_hash: str, canonical: str) -> str:
        return hmac.new(self._hmac_key, (prev_hash + canonical).encode(), hashlib.sha3_512).hexdigest()

    def _append_audit(self, record: dict):
        canonical = self._canonical(record)
        new_hash = self._mac(self._last_hash, canonical)
        self.audit_chain.append({
            "hash": new_hash,
            "prev_hash": self._last_hash,
            "user_id": record["user_id"],
            "risk_score": record["risk_score"],
            "decision": record["decision"],
            "timestamp": record["timestamp"],
            "record_digest": hashlib.sha3_512(canonical.encode()).hexdigest(),
            "_canonical": canonical,  # kept so the chain is independently verifiable
        })
        self._last_hash = new_hash

    def verify_audit_chain(self) -> bool:
        prev = "0" * 128
        for entry in self.audit_chain:
            canonical = entry.get("_canonical", "")
            if hashlib.sha3_512(canonical.encode()).hexdigest() != entry["record_digest"]:
                return False  # a record field was altered
            if self._mac(prev, canonical) != entry["hash"] or entry["prev_hash"] != prev:
                return False  # chain link broken / recompute attempted without key
            prev = entry["hash"]
        return True

    # ------------------------------------------ persistence rehydration hooks
    def restore_audit_chain(self, entries: list[dict]) -> None:
        """Reload a persisted audit chain (e.g. from SQLite) so verification and
        future appends continue seamlessly across restarts."""
        self.audit_chain = list(entries)
        self._last_hash = entries[-1]["hash"] if entries else "0" * 128

    def warm_baseline_from_events(self, events: list[dict]) -> None:
        """Rebuild per-user UEBA baselines from historical events (no scoring,
        no audit writes) — used on boot to restore behavioural context."""
        for e in events:
            self._update_baseline(e["user_id"], e)

    # ------------------------------------------------------------- evaluation
    def evaluate(self, n_users: int = 50, history: int = 15, per_class: int = 10) -> dict:
        """Realistic UEBA evaluation. Builds a population of users, lets each
        establish their OWN normal baseline, then tests normal / subtle / blatant
        events for those known users. Subtle anomalies are abnormal *for that
        user* — which is the whole point of behavioural analytics.

        Reports discrimination AND the two metrics that decide whether a SOC can
        actually run this: false-positive rate on normal traffic, and recall on
        subtle "low and slow" threats. Side-effect-free (baselines/audit chain
        are snapshotted and restored)."""
        from sklearn.metrics import average_precision_score, roc_auc_score

        saved_baselines = self._baselines
        self._baselines = {}
        try:
            users = [(f"U-eval-{i:03d}", "admin" if i % 5 == 0 else "employee") for i in range(n_users)]
            for uid, role in users:
                for _ in range(history):
                    self._update_baseline(uid, generate_event(user_id=uid, role=role))

            def risk_only(ev):
                X = np.array([[ev[c] for c in FEATURE_COLUMNS]])
                risk = min(100.0, self.W_ML * self._ml_score(X)
                           + self.W_RULE * self._rule_based_score(ev)[0]
                           + self.W_BASELINE * self._baseline_score(ev)[0])
                if risk >= self.T_BLOCK:
                    dec = "BLOCK_AND_ESCALATE"
                elif risk >= self.T_STEP_UP:
                    dec = "STEP_UP_AUTH"
                else:
                    dec = "ALLOW"
                return risk, dec

            normal, subtle, blatant = [], [], []
            for uid, role in users:
                for _ in range(per_class):
                    normal.append(risk_only(generate_event(user_id=uid, role=role)))
                    subtle.append(risk_only(generate_event(user_id=uid, role=role, anomaly="subtle")))
                    blatant.append(risk_only(generate_event(user_id=uid, role=role, anomaly="blatant")))
        finally:
            self._baselines = saved_baselines

        n = len(normal)
        y = [0] * n + [1] * (2 * n)
        scores = [r for r, _ in normal] + [r for r, _ in subtle] + [r for r, _ in blatant]
        return {
            "roc_auc": round(roc_auc_score(y, scores), 3),
            "pr_auc": round(average_precision_score(y, scores), 3),
            "normal_false_positive_rate": round(sum(1 for _, d in normal if d != "ALLOW") / n, 3),
            "subtle_recall": round(sum(1 for _, d in subtle if d != "ALLOW") / n, 3),
            "blatant_recall": round(sum(1 for _, d in blatant if d != "ALLOW") / n, 3),
        }
