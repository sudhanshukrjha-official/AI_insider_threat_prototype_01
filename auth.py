"""
auth.py
-------
Authentication for the prototype: password hashing (stdlib PBKDF2 — no external
crypto dependency), JWT issuance/verification (PyJWT), and a FastAPI dependency
that protects endpoints.

Two role-based demo accounts are seeded on first boot:
    admin   / admin123     -> role "admin"    (SOC Administrator, full access)
    analyst / analyst123   -> role "analyst"  (Security Analyst)

Change the seed passwords (and set a strong JWT_SECRET) before any real use.
"""

import binascii
import hashlib
import hmac
import os
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

import db

TOKEN_TTL_HOURS = 8
_bearer = HTTPBearer(auto_error=False)

# username, password, role, display_name
SEED_USERS = [
    ("admin", "admin123", "admin", "SOC Administrator"),
    ("analyst", "analyst123", "analyst", "Security Analyst"),
]


def _jwt_secret() -> str:
    return os.getenv("JWT_SECRET", "dev-insecure-secret-change-me")


# ----------------------------------------------------------- password hashing
def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    iters = 200_000
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iters)
    return f"pbkdf2_sha256${iters}${binascii.hexlify(salt).decode()}${binascii.hexlify(dk).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, iters, salt_hex, hash_hex = stored.split("$")
        dk = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), binascii.unhexlify(salt_hex), int(iters)
        )
        return hmac.compare_digest(binascii.hexlify(dk).decode(), hash_hex)
    except Exception:
        return False


# -------------------------------------------------------------------- tokens
def create_access_token(username: str, role: str) -> str:
    payload = {
        "sub": username,
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(hours=TOKEN_TTL_HOURS),
    }
    return jwt.encode(payload, _jwt_secret(), algorithm="HS256")


def decode_token(token: str) -> dict:
    return jwt.decode(token, _jwt_secret(), algorithms=["HS256"])


# --------------------------------------------------------------------- seeding
def seed_users() -> None:
    if db.count_users() > 0:
        return
    for username, password, role, display_name in SEED_USERS:
        db.insert_user(username, hash_password(password), role, display_name)


def authenticate(username: str, password: str) -> dict | None:
    user = db.get_user(username)
    if user and verify_password(password, user["password_hash"]):
        return user
    return None


# ------------------------------------------------------------ FastAPI depend
def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(_bearer),
) -> dict:
    if credentials is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    try:
        payload = decode_token(credentials.credentials)
    except Exception:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token")
    return {"username": payload["sub"], "role": payload["role"]}
