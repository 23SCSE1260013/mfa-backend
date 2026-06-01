"""
crypto.py — All cryptographic operations
─────────────────────────────────────────
Implements:
  1. PBKDF2-SHA256 password hashing (no bcrypt needed)
  2. TOTP (RFC 6238) from scratch using Python stdlib
  3. HOTP (RFC 4226) — base algorithm TOTP uses
  4. JWT creation and verification
  5. Secure random OTP generation
  6. TOTP secret + QR URL generation
"""

import os
import hmac
import hashlib
import struct
import time
import base64
import secrets
import json
from datetime import datetime, timezone
from flask import current_app

import jwt as pyjwt


# ═══════════════════════════════════════════════════════════════════
#  PASSWORD HASHING — PBKDF2-SHA256
# ═══════════════════════════════════════════════════════════════════

def hash_password(password: str) -> str:
    """
    Hash a password using PBKDF2-SHA256.
    
    Returns a single storable string:  salt_hex$hash_hex
    
    Why PBKDF2?
    - Deliberately slow (iterations = 260,000) to resist brute-force
    - OWASP recommended standard
    - Uses random salt per password to defeat rainbow tables
    """
    salt = os.urandom(32)                          # 256-bit random salt
    iterations = current_app.config["PBKDF2_ITERATIONS"]
    algo       = current_app.config["PBKDF2_ALGO"]

    dk = hashlib.pbkdf2_hmac(
        hash_name   = algo,
        password    = password.encode("utf-8"),
        salt        = salt,
        iterations  = iterations,
    )

    return f"{salt.hex()}${dk.hex()}${iterations}${algo}"


def verify_password(password: str, stored_hash: str) -> bool:
    """
    Constant-time comparison to prevent timing attacks.
    Recomputes PBKDF2 with the stored salt and compares.
    """
    try:
        salt_hex, hash_hex, iterations, algo = stored_hash.split("$")
        salt       = bytes.fromhex(salt_hex)
        iterations = int(iterations)

        dk = hashlib.pbkdf2_hmac(
            hash_name   = algo,
            password    = password.encode("utf-8"),
            salt        = salt,
            iterations  = iterations,
        )

        # hmac.compare_digest prevents timing attacks
        return hmac.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False


# ═══════════════════════════════════════════════════════════════════
#  HOTP — RFC 4226  (the base algorithm TOTP builds on)
# ═══════════════════════════════════════════════════════════════════

def hotp(secret_b32: str, counter: int, digits: int = 6) -> str:
    """
    HMAC-Based One-Time Password (RFC 4226).
    
    Algorithm:
      1. Decode the Base32 secret key
      2. Pack the counter as an 8-byte big-endian integer
      3. Compute HMAC-SHA1(key, counter_bytes)
      4. Dynamic truncation: offset = last nibble of HMAC
      5. Extract 4 bytes at offset, mask to 31 bits
      6. Modulo 10^digits to get the OTP
    
    Args:
        secret_b32: Base32-encoded shared secret (from setup QR)
        counter:    Monotonic counter (time step for TOTP)
        digits:     OTP length (6 standard)
    """
    key          = base64.b32decode(secret_b32.upper().replace(" ", ""), casefold=True)
    counter_bytes = struct.pack(">Q", counter)          # 8-byte big-endian

    mac           = hmac.new(key, counter_bytes, hashlib.sha1).digest()  # 20 bytes

    # Dynamic truncation
    offset        = mac[-1] & 0x0F                      # last nibble
    truncated     = struct.unpack(">I", mac[offset:offset+4])[0]
    truncated     = truncated & 0x7FFFFFFF              # clear top bit

    otp           = truncated % (10 ** digits)
    return str(otp).zfill(digits)


# ═══════════════════════════════════════════════════════════════════
#  TOTP — RFC 6238  (Time-Based OTP)
# ═══════════════════════════════════════════════════════════════════

def totp(secret_b32: str, digits: int = 6, step: int = 30) -> str:
    """
    Time-Based One-Time Password (RFC 6238).
    
    Extends HOTP by deriving the counter from wall-clock time:
      counter = floor(unix_time / step)
    
    Default step = 30 seconds → code changes every 30s.
    Both client (authenticator app) and server compute the same
    counter independently — no transmission of the OTP needed.
    """
    counter = int(time.time()) // step
    return hotp(secret_b32, counter, digits)


def verify_totp(secret_b32: str, token: str, window: int = 1) -> bool:
    """
    Verify a TOTP token with clock-skew tolerance.
    
    Checks window steps before and after current time to account
    for small clock differences between client and server (±30s).
    """
    counter = int(time.time()) // 30
    for delta in range(-window, window + 1):
        expected = hotp(secret_b32, counter + delta)
        if hmac.compare_digest(expected, str(token)):
            return True
    return False


def generate_totp_secret() -> str:
    """Generate a cryptographically random 20-byte Base32 secret."""
    raw    = secrets.token_bytes(20)                    # 160-bit secret
    secret = base64.b32encode(raw).decode("utf-8")
    return secret


def totp_qr_url(secret: str, email: str, issuer: str) -> str:
    """
    Build an otpauth:// URI for QR code generation.
    
    Format:  otpauth://totp/{issuer}:{email}?secret={secret}&issuer={issuer}
    This URI is what authenticator apps (Google Authenticator, Authy) read.
    """
    label = f"{issuer}:{email}"
    return (
        f"otpauth://totp/{label}"
        f"?secret={secret}"
        f"&issuer={issuer}"
        f"&algorithm=SHA1"
        f"&digits=6"
        f"&period=30"
    )


# ═══════════════════════════════════════════════════════════════════
#  JWT — JSON Web Tokens
# ═══════════════════════════════════════════════════════════════════

def create_jwt(email: str, mfa_verified: bool = False, method: str = None) -> str:
    """
    Create a signed JWT with MFA claims.
    
    Payload includes:
      sub    — subject (email)
      mfa    — whether MFA factor was verified
      method — which MFA method was used
      iat    — issued at (Unix timestamp)
      exp    — expiry (Unix timestamp)
    """
    now = datetime.now(timezone.utc)
    expiry_hours = current_app.config["JWT_EXPIRY_HOURS"]

    payload = {
        "sub":    email,
        "mfa":    mfa_verified,
        "method": method,
        "iat":    int(now.timestamp()),
        "exp":    int(now.timestamp()) + (expiry_hours * 3600),
    }

    token = pyjwt.encode(
        payload,
        current_app.config["SECRET_KEY"],
        algorithm="HS256",
    )
    return token


def decode_jwt(token: str) -> dict:
    """Decode and verify a JWT. Raises exception if invalid/expired."""
    return pyjwt.decode(
        token,
        current_app.config["SECRET_KEY"],
        algorithms=["HS256"],
    )


# ═══════════════════════════════════════════════════════════════════
#  RANDOM OTP (for SMS / Email)
# ═══════════════════════════════════════════════════════════════════

def generate_otp(digits: int = 6) -> str:
    """
    Cryptographically secure random OTP.
    Uses secrets module (backed by os.urandom) — NOT random.randint.
    """
    upper = 10 ** digits
    return str(secrets.randbelow(upper)).zfill(digits)
