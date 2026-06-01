"""
routes/auth.py — All MFA authentication endpoints
──────────────────────────────────────────────────

Endpoints:
  POST /api/auth/register      — create account
  POST /api/auth/login         — verify password → issue pre-MFA token
  POST /api/auth/setup-totp    — generate TOTP secret + QR URL
  POST /api/auth/confirm-totp  — confirm TOTP setup with first code
  POST /api/auth/send-otp      — send SMS or Email OTP
  POST /api/auth/verify-otp    — verify any OTP → issue final JWT
  GET  /api/auth/me            — validate JWT and return user info
"""

import time
import secrets
from flask import Blueprint, request, jsonify, current_app

import database as db
import crypto
from services import send_sms_otp, send_email_otp

auth_bp = Blueprint("auth", __name__)


# ── helpers ───────────────────────────────────────────────────────

def ok(data: dict, code: int = 200):
    return jsonify({"success": True,  **data}), code

def err(message: str, code: int = 400):
    return jsonify({"success": False, "message": message}), code

def get_json():
    data = request.get_json(silent=True)
    if data is None:
        data = {}
    return data

def handle_options():
    """Return 200 for CORS preflight OPTIONS requests."""
    if request.method == "OPTIONS":
        return jsonify({}), 200
    return None


# ══════════════════════════════════════════════════════════════════
#  1. REGISTER
# ══════════════════════════════════════════════════════════════════

@auth_bp.route("/register", methods=["POST", "OPTIONS"])
def register():
    """
    Register a new user.

    Body:  { name, email, phone, password }
    Returns: { success, message }
    """
    if r := handle_options(): return r

    data     = get_json()
    name     = data.get("name",     "").strip()
    email    = data.get("email",    "").strip().lower()
    phone    = data.get("phone",    "").strip()
    password = data.get("password", "")

    # ── Validation
    if not all([name, email, password]):
        return err("name, email and password are required")
    if "@" not in email or "." not in email:
        return err("Invalid email address")
    if len(password) < 6:
        return err("Password must be at least 6 characters")
    if db.user_exists(email):
        return err("An account with this email already exists")

    # ── Hash password with PBKDF2-SHA256
    password_hash = crypto.hash_password(password)

    # ── Store user
    db.create_user(email, {
        "name":          name,
        "email":         email,
        "phone":         phone,
        "password_hash": password_hash,
        "totp_secret":   None,       # set during TOTP setup
        "mfa_enabled":   False,
        "created_at":    time.time(),
    })

    print(f"[REGISTER] New user: {email}")
    return ok({"message": f"Account created for {name}"}, code=201)


# ══════════════════════════════════════════════════════════════════
#  2. LOGIN (Factor 1 — Password)
# ══════════════════════════════════════════════════════════════════

@auth_bp.route("/login", methods=["POST", "OPTIONS"])
def login():
    """
    Verify email + password.

    On success, returns a short-lived pre-MFA token.
    Frontend uses this token to call /send-otp or /verify-otp.

    Body:    { email, password }
    Returns: { success, token, mfa_required }
    """
    if r := handle_options(): return r

    data     = get_json()
    email    = data.get("email",    "").strip().lower()
    password = data.get("password", "")

    if not email or not password:
        return err("Email and password are required")

    user = db.get_user(email)

    # ── Always do the hash check to prevent timing-based user enumeration
    dummy_hash = "a" * 64 + "$" + "b" * 64 + "$260000$sha256"
    stored     = user["password_hash"] if user else dummy_hash

    if not user or not crypto.verify_password(password, stored):
        return err("Incorrect email or password", code=401)

    # ── Issue a short-lived pre-MFA token (5 minutes)
    temp_token = secrets.token_urlsafe(32)
    db.store_temp_token(temp_token, email, expires_at=time.time() + 300)

    print(f"[LOGIN] Factor 1 passed: {email}")
    return ok({
        "token":        temp_token,
        "mfa_required": True,
        "name":         user["name"],
        "message":      "Password verified. Complete MFA to continue.",
    })


# ══════════════════════════════════════════════════════════════════
#  3. SETUP TOTP — generate secret + QR URL
# ══════════════════════════════════════════════════════════════════

@auth_bp.route("/setup-totp", methods=["POST", "OPTIONS"])
def setup_totp():
    """
    Generate a TOTP secret for the user and return a QR URI.

    The frontend renders the URI as a QR code for the user to scan
    with Google Authenticator / Authy.

    Body:    { email }
    Returns: { success, secret, qr_url }
    """
    if r := handle_options(): return r

    data  = get_json()
    email = data.get("email", "").strip().lower()

    user = db.get_user(email)
    if not user:
        return err("User not found", code=404)

    secret  = crypto.generate_totp_secret()
    qr_url  = crypto.totp_qr_url(secret, email, current_app.config["ISSUER"])

    # Store the secret temporarily — confirmed in /confirm-totp
    db.update_user(email, {"totp_secret_pending": secret})

    print(f"[TOTP SETUP] Secret generated for: {email}")
    return ok({"secret": secret, "qr_url": qr_url})


# ══════════════════════════════════════════════════════════════════
#  4. CONFIRM TOTP SETUP
# ══════════════════════════════════════════════════════════════════

@auth_bp.route("/confirm-totp", methods=["POST", "OPTIONS"])
def confirm_totp():
    """
    Verify the first TOTP code from the user's app to confirm setup.

    Body:    { email, code }
    Returns: { success, message }
    """
    if r := handle_options(): return r

    data  = get_json()
    email = data.get("email", "").strip().lower()
    code  = str(data.get("code", "")).strip()

    user = db.get_user(email)
    if not user:
        return err("User not found", code=404)

    pending_secret = user.get("totp_secret_pending")
    if not pending_secret:
        return err("No pending TOTP setup found. Call /setup-totp first.")

    window = current_app.config["TOTP_WINDOW"]
    if not crypto.verify_totp(pending_secret, code, window):
        return err("Invalid code. Make sure your phone's clock is correct.")

    # ── Promote pending secret to active
    db.update_user(email, {
        "totp_secret":         pending_secret,
        "totp_secret_pending": None,
        "mfa_enabled":         True,
    })

    print(f"[TOTP SETUP] Confirmed for: {email}")
    return ok({"message": "TOTP authenticator linked successfully."})


# ══════════════════════════════════════════════════════════════════
#  5. SEND OTP — SMS or Email
# ══════════════════════════════════════════════════════════════════

@auth_bp.route("/send-otp", methods=["POST", "OPTIONS"])
def send_otp():
    """
    Generate and send a 6-digit OTP via SMS or Email.

    Body:    { method: "sms"|"email", email }
    Returns: { success, message, demo }
    """
    if r := handle_options(): return r

    data   = get_json()
    method = data.get("method", "").lower()
    email  = data.get("email",  "").strip().lower()

    if method not in ("sms", "email"):
        return err("method must be 'sms' or 'email'")

    user = db.get_user(email)
    if not user:
        return err("User not found", code=404)

    otp      = crypto.generate_otp(6)
    expiry   = time.time() + current_app.config["OTP_EXPIRY_SECS"]
    db.store_otp(email, otp, method, expiry)

    if method == "sms":
        phone = user.get("phone", "")
        if not phone:
            return err("No phone number registered for this account")
        result = send_sms_otp(phone, otp)
    else:
        result = send_email_otp(email, otp)

    if not result["success"]:
        return err(f"Failed to send OTP: {result.get('error', 'unknown')}", code=500)

    print(f"[SEND OTP] method={method} email={email} otp={otp} demo={result.get('demo', False)}")
    return ok({
        "message": f"OTP sent via {method}",
        "demo":    result.get("demo", False),
        # In production: NEVER return the OTP in the response.
        # Only in demo mode for testing:
        **({"otp_demo": otp} if result.get("demo") else {}),
    })


# ══════════════════════════════════════════════════════════════════
#  6. VERIFY OTP — Factor 2 verification → issue final JWT
# ══════════════════════════════════════════════════════════════════

@auth_bp.route("/verify-otp", methods=["POST", "OPTIONS"])
def verify_otp():
    """
    Verify the second factor (TOTP, SMS OTP, or Email OTP).
    On success, issue a full JWT with mfa=True.

    Body:    { code, method, email }
    Returns: { success, token, message }
    """
    if r := handle_options(): return r

    data   = get_json()
    code   = str(data.get("code",   "")).strip()
    method = data.get("method", "totp").lower()
    email  = data.get("email",  "").strip().lower()

    if not code or not email:
        return err("code and email are required")

    user = db.get_user(email)
    if not user:
        return err("User not found", code=404)

    verified = False

    # ── TOTP verification
    if method == "totp":
        secret = user.get("totp_secret")
        if not secret:
            return err("TOTP not set up for this account. Use /setup-totp first.")
        window   = current_app.config["TOTP_WINDOW"]
        verified = crypto.verify_totp(secret, code, window)

    # ── SMS / Email OTP verification
    elif method in ("sms", "email"):
        stored = db.get_otp(email)

        if not stored:
            return err("No OTP found. Please request a new code.")

        if time.time() > stored["expires_at"]:
            db.clear_otp(email)
            return err("OTP has expired. Please request a new code.")

        max_attempts = current_app.config["MAX_OTP_ATTEMPTS"]
        if stored["attempts"] >= max_attempts:
            db.clear_otp(email)
            return err("Too many failed attempts. Please request a new code.", code=429)

        if stored["method"] != method:
            return err(f"Code was sent via {stored['method']}, not {method}")

        # Constant-time comparison
        if secrets.compare_digest(stored["code"], code):
            verified = True
            db.clear_otp(email)
        else:
            db.increment_otp_attempt(email)

    else:
        return err(f"Unknown method: {method}")

    if not verified:
        return err("Incorrect code. Please try again.", code=401)

    # ── Issue full JWT (MFA verified)
    token = crypto.create_jwt(email, mfa_verified=True, method=method)

    print(f"[VERIFY OTP] MFA passed: email={email} method={method}")
    return ok({
        "token":   token,
        "message": "Authentication complete.",
        "email":   email,
        "name":    user["name"],
    })


# ══════════════════════════════════════════════════════════════════
#  7. ME — validate JWT
# ══════════════════════════════════════════════════════════════════

@auth_bp.route("/me", methods=["GET", "OPTIONS"])
def me():
    """
    Return current user info from JWT.

    Header:  Authorization: Bearer <token>
    Returns: { success, email, name, mfa, method }
    """
    if r := handle_options(): return r

    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return err("Missing or invalid Authorization header", code=401)

    token = auth_header.split(" ", 1)[1]
    try:
        payload = crypto.decode_jwt(token)
    except Exception as e:
        return err(f"Invalid or expired token: {e}", code=401)

    email = payload["sub"]
    user  = db.get_user(email)
    if not user:
        return err("User not found", code=404)

    return ok({
        "email":  email,
        "name":   user["name"],
        "mfa":    payload.get("mfa", False),
        "method": payload.get("method"),
    })
