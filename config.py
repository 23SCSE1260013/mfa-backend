"""
config.py — All configuration in one place.
Copy .env.example to .env and fill in your real values.
"""

import os
from dotenv import load_dotenv

load_dotenv()  # reads .env file if present

class Config:
    # ── Security ──────────────────────────────────────────────
    SECRET_KEY        = os.getenv("SECRET_KEY", "change-me-in-production-use-random-32-bytes")
    JWT_EXPIRY_HOURS  = int(os.getenv("JWT_EXPIRY_HOURS", "1"))
    OTP_EXPIRY_SECS   = int(os.getenv("OTP_EXPIRY_SECS",  "600"))   # 10 min
    MAX_OTP_ATTEMPTS  = int(os.getenv("MAX_OTP_ATTEMPTS",  "3"))
    TOTP_WINDOW       = 1          # accept 1 step before/after (±30s clock skew)

    # ── App identity (shown in TOTP QR codes) ────────────────
    APP_NAME          = os.getenv("APP_NAME", "SecureAuth")
    ISSUER            = os.getenv("ISSUER",   "secureauth.local")

    # ── Fast2SMS (SMS OTP) ────────────────────────────────────
    # Get your free API key from https://fast2sms.com
    FAST2SMS_API_KEY  = os.getenv("FAST2SMS_API_KEY", "YOUR_FAST2SMS_KEY_HERE")
    FAST2SMS_URL      = "https://www.fast2sms.com/dev/bulkV2"

    # ── Email OTP (Gmail SMTP) ────────────────────────────────
    # Use an App Password, not your real Gmail password.
    # Google Account → Security → App Passwords → generate one.
    EMAIL_HOST        = os.getenv("EMAIL_HOST",     "smtp.gmail.com")
    EMAIL_PORT        = int(os.getenv("EMAIL_PORT", "587"))
    EMAIL_USER        = os.getenv("EMAIL_USER",     "your-email@gmail.com")
    EMAIL_PASSWORD    = os.getenv("EMAIL_PASSWORD", "your-app-password")
    EMAIL_FROM        = os.getenv("EMAIL_FROM",     "SecureAuth <your-email@gmail.com>")

    # ── PBKDF2 Password Hashing ───────────────────────────────
    PBKDF2_ITERATIONS = 260_000    # OWASP recommended minimum (2023)
    PBKDF2_ALGO       = "sha256"
