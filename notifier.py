"""
notifier.py
-----------
Dispatches alerts when an event is scored BLOCK_AND_ESCALATE.

Two channels, both OPTIONAL and independent:
  - Email via stdlib smtplib (set SMTP_* + ALERT_EMAIL_TO)
  - SMS   via Twilio       (set TWILIO_* + ALERT_SMS_TO)

Graceful degradation: if a channel's credentials are absent, that channel is
skipped and the alert is recorded as "SIMULATED" so the dashboard can still show
"would have alerted <recipient>". This function NEVER raises into the request
path — a failed send is logged and recorded, not fatal.
"""

import os
import smtplib
import ssl
from email.message import EmailMessage

import db


def _summary(result: dict) -> tuple[str, str]:
    subject = f"[INSIDER THREAT] {result['decision']} — {result['user_id']} (risk {result['risk_score']})"
    body = (
        f"High-risk privileged-access event detected.\n\n"
        f"User:      {result['user_id']} ({result.get('role', '?')})\n"
        f"Action:    {result.get('action', '?')}\n"
        f"Risk:      {result['risk_score']}  ->  {result['decision']}\n"
        f"Time:      {result.get('timestamp', '?')}\n"
        f"Geo:       {result.get('geo_location', '?')}\n"
        f"Reasons:   " + "; ".join(result.get("reasons", [])) + "\n"
    )
    return subject, body


def _send_email(subject: str, body: str) -> str | None:
    host = os.getenv("SMTP_HOST")
    to = os.getenv("ALERT_EMAIL_TO")
    if not (host and to):
        return None
    port = int(os.getenv("SMTP_PORT", "587"))
    user = os.getenv("SMTP_USER")
    password = os.getenv("SMTP_PASS")
    sender = os.getenv("SMTP_FROM", user or "alerts@example.com")

    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, sender, to
    msg.set_content(body)

    with smtplib.SMTP(host, port, timeout=15) as server:
        server.starttls(context=ssl.create_default_context())
        if user and password:
            server.login(user, password)
        server.send_message(msg)
    return to


def _send_sms(body: str) -> str | None:
    sid = os.getenv("TWILIO_ACCOUNT_SID")
    token = os.getenv("TWILIO_AUTH_TOKEN")
    from_ = os.getenv("TWILIO_FROM")
    to = os.getenv("ALERT_SMS_TO")
    if not (sid and token and from_ and to):
        return None
    from twilio.rest import Client  # lazy import so the package is optional

    Client(sid, token).messages.create(body=body[:600], from_=from_, to=to)
    return to


def send_alert(result: dict) -> dict:
    """Fire configured channels for a high-risk event; record the outcome.
    Returns a summary dict and persists a notification row."""
    subject, body = _summary(result)
    channels, details, any_real = [], [], False

    for name, fn, payload in (("email", _send_email, (subject, body)), ("sms", _send_sms, (body,))):
        try:
            recipient = fn(*payload)
            if recipient:
                channels.append(name)
                details.append(f"{name}->{recipient}")
                any_real = True
        except Exception as exc:  # never fatal
            details.append(f"{name} FAILED: {exc}")

    if any_real:
        status = "SENT"
    else:
        status = "SIMULATED"
        details.append("no channel configured — set SMTP_*/TWILIO_* in .env for real delivery")

    detail = "; ".join(details)
    db.insert_notification(result["user_id"], result["risk_score"], result["decision"],
                           channels, status, detail)
    return {"status": status, "channels": channels, "detail": detail}
