"""
database.py — Simple in-memory store for demo purposes.
─────────────────────────────────────────────────────────
In a real project, replace this with SQLAlchemy + PostgreSQL or SQLite.

Structure:
  USERS  = { email: { name, phone, password_hash, totp_secret, mfa_enabled } }
  OTPS   = { email: { code, method, expires_at, attempts } }
  TOKENS = { token: { email, expires_at } }  ← pre-MFA temp tokens
"""

import threading

_lock = threading.Lock()

USERS  = {}   # persistent across requests (resets on server restart)
OTPS   = {}   # short-lived OTP store
TOKENS = {}   # short-lived pre-MFA tokens


# ── User helpers ──────────────────────────────────────────────────────────────

def get_user(email: str) -> dict | None:
    return USERS.get(email.lower())

def create_user(email: str, data: dict) -> dict:
    with _lock:
        USERS[email.lower()] = data
    return data

def update_user(email: str, updates: dict):
    with _lock:
        if email.lower() in USERS:
            USERS[email.lower()].update(updates)

def user_exists(email: str) -> bool:
    return email.lower() in USERS


# ── OTP helpers ───────────────────────────────────────────────────────────────

def store_otp(email: str, code: str, method: str, expires_at: float):
    with _lock:
        OTPS[email.lower()] = {
            "code":       code,
            "method":     method,
            "expires_at": expires_at,
            "attempts":   0,
        }

def get_otp(email: str) -> dict | None:
    return OTPS.get(email.lower())

def increment_otp_attempt(email: str):
    with _lock:
        if email.lower() in OTPS:
            OTPS[email.lower()]["attempts"] += 1

def clear_otp(email: str):
    with _lock:
        OTPS.pop(email.lower(), None)


# ── Pre-MFA token helpers ─────────────────────────────────────────────────────

def store_temp_token(token: str, email: str, expires_at: float):
    with _lock:
        TOKENS[token] = {"email": email, "expires_at": expires_at}

def get_temp_token(token: str) -> dict | None:
    return TOKENS.get(token)

def clear_temp_token(token: str):
    with _lock:
        TOKENS.pop(token, None)
