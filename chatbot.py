"""
chatbot.py
----------
AI help assistant for the SOC dashboard, powered by NVIDIA NIM
(https://build.nvidia.com). The NIM endpoint is OpenAI-compatible, so we use the
`openai` SDK pointed at NVIDIA's base URL — no special client needed.

The assistant does two jobs:
  1. Answers "how do I use this / what does X mean" help questions.
  2. Explains the CURRENT risk situation, because each request is given live
     context (dashboard stats + the top alerts) pulled from the database.

Configuration (env):
  NVIDIA_API_KEY   — required for live answers (create at build.nvidia.com)
  NVIDIA_MODEL     — default "meta/llama-3.3-70b-instruct"
  NVIDIA_BASE_URL  — default "https://integrate.api.nvidia.com/v1"

If NVIDIA_API_KEY is absent the assistant returns a clear offline message rather
than raising, so the rest of the app keeps working.
"""

import os

import db

DEFAULT_MODEL = "meta/llama-3.3-70b-instruct"
DEFAULT_BASE_URL = "https://integrate.api.nvidia.com/v1"

SYSTEM_PROMPT = (
    "You are the built-in help assistant for an Insider Threat & Privileged "
    "Access Misuse detection dashboard. The system scores each privileged-access "
    "event 0-100 using a hybrid engine: a calibrated Isolation Forest (global "
    "anomaly), per-user UEBA baselines (deviation from a user's own history), and "
    "an explainable rules engine. Decisions are ALLOW (<25), STEP_UP_AUTH (25-70, "
    "a re-auth challenge), or BLOCK_AND_ESCALATE (>=70). Every decision is written "
    "to an HMAC-SHA3-512 tamper-evident audit chain. Answer concisely and "
    "practically. When asked about current alerts, use the LIVE CONTEXT provided. "
    "If you are unsure, say so — never invent alert data."
)


def _live_context() -> str:
    try:
        stats = db.dashboard_counts()
        top = db.get_alerts(limit=5)
        lines = [
            f"Events: {stats['total_events']} | high(block): {stats['high_risk']} | "
            f"medium(step-up): {stats['medium_risk']} | low(allow): {stats['low_risk']} | "
            f"users: {stats['users_monitored']}",
            "Top alerts by risk:",
        ]
        for a in top:
            lines.append(
                f"  - {a['user_id']} ({a.get('role')}) {a.get('action')} risk={a['risk_score']} "
                f"{a['decision']} :: {'; '.join(a.get('reasons', []))}"
            )
        return "\n".join(lines)
    except Exception:
        return "(live context unavailable)"


def answer(message: str) -> dict:
    api_key = os.getenv("NVIDIA_API_KEY")
    if not api_key:
        return {
            "reply": (
                "🔌 AI help is offline. Set NVIDIA_API_KEY in your .env (create a "
                "key at https://build.nvidia.com/settings/api-keys) and restart to "
                "enable the assistant. In the meantime: use the Simulate buttons to "
                "generate events, and the alerts table shows the risk reasons for each."
            ),
            "online": False,
        }

    try:
        from openai import OpenAI  # lazy import so the package is optional

        client = OpenAI(api_key=api_key, base_url=os.getenv("NVIDIA_BASE_URL", DEFAULT_BASE_URL))
        completion = client.chat.completions.create(
            model=os.getenv("NVIDIA_MODEL", DEFAULT_MODEL),
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "system", "content": "LIVE CONTEXT:\n" + _live_context()},
                {"role": "user", "content": message},
            ],
            temperature=0.3,
            max_tokens=600,
        )
        return {"reply": completion.choices[0].message.content, "online": True}
    except Exception as exc:
        return {"reply": f"AI assistant error: {exc}", "online": False}
