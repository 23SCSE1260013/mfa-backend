"""
services.py — External integrations
─────────────────────────────────────
1. Fast2SMS  — send SMS OTP to Indian phone numbers
2. Gmail SMTP — send Email OTP
"""

import smtplib
import requests
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from flask import current_app


# ═══════════════════════════════════════════════════════════════════
#  SMS — Fast2SMS
# ═══════════════════════════════════════════════════════════════════

def send_sms_otp(phone: str, otp: str) -> dict:
    """
    Send OTP via Fast2SMS DLT route.

    Fast2SMS free tier:
    - Sign up at https://fast2sms.com
    - Dashboard → Dev API → copy your API key
    - Paste it in your .env as FAST2SMS_API_KEY

    Phone format: 10-digit Indian number (no +91 prefix needed)
    """
    api_key = current_app.config["FAST2SMS_API_KEY"]

    if api_key == "YOUR_FAST2SMS_KEY_HERE":
        # Demo mode — print to console instead of sending
        print(f"\n[SMS DEMO] To: {phone}  OTP: {otp}\n")
        return {"success": True, "demo": True}

    # Strip +91 or country code if present
    phone_clean = phone.strip().replace("+91", "").replace(" ", "").replace("-", "")
    if len(phone_clean) != 10:
        return {"success": False, "error": "Invalid phone number (need 10 digits)"}

    headers = {
        "authorization": api_key,
        "Content-Type":  "application/x-www-form-urlencoded",
    }
    payload = {
        "variables_values": otp,
        "route":            "otp",           # Fast2SMS OTP route (free tier)
        "numbers":          phone_clean,
    }

    try:
        resp = requests.post(
            current_app.config["FAST2SMS_URL"],
            headers = headers,
            data    = payload,
            timeout = 8,
        )
        data = resp.json()
        if data.get("return") is True:
            return {"success": True}
        else:
            return {"success": False, "error": data.get("message", "Unknown error")}
    except requests.Timeout:
        return {"success": False, "error": "Fast2SMS timed out"}
    except Exception as e:
        return {"success": False, "error": str(e)}


# ═══════════════════════════════════════════════════════════════════
#  EMAIL — Gmail SMTP
# ═══════════════════════════════════════════════════════════════════

def send_email_otp(to_email: str, otp: str) -> dict:
    """
    Send OTP via Gmail SMTP using an App Password.

    Setup steps:
    1. Go to https://myaccount.google.com/security
    2. Enable 2-Step Verification
    3. App Passwords → Select app: Mail → Generate
    4. Copy the 16-char password → paste in .env as EMAIL_PASSWORD

    Note: never use your real Gmail password here.
    """
    host     = current_app.config["EMAIL_HOST"]
    port     = current_app.config["EMAIL_PORT"]
    user     = current_app.config["EMAIL_USER"]
    password = current_app.config["EMAIL_PASSWORD"]
    sender   = current_app.config["EMAIL_FROM"]
    app_name = current_app.config["APP_NAME"]

    if user == "your-email@gmail.com":
        # Demo mode — print to console
        print(f"\n[EMAIL DEMO] To: {to_email}  OTP: {otp}\n")
        return {"success": True, "demo": True}

    # Build a clean HTML email
    msg = MIMEMultipart("alternative")
    msg["Subject"] = f"{app_name}: Your verification code is {otp}"
    msg["From"]    = sender
    msg["To"]      = to_email

    html = f"""
    <div style="font-family:sans-serif;max-width:480px;margin:0 auto;padding:32px;background:#0b0c0f;border-radius:16px;color:#f0f2f7">
        <h2 style="font-size:22px;margin-bottom:8px">Your verification code</h2>
        <p style="color:#6b7280;margin-bottom:24px">Use this code to complete sign-in to {app_name}.</p>
        <div style="background:#1c1f27;border-radius:12px;padding:20px;text-align:center;margin-bottom:24px">
            <span style="font-family:monospace;font-size:36px;letter-spacing:10px;color:#4f8ef7">{otp}</span>
        </div>
        <p style="color:#6b7280;font-size:13px">
            This code expires in <strong style="color:#f0f2f7">10 minutes</strong>.
            If you did not request this, ignore this email.
        </p>
    </div>
    """
    msg.attach(MIMEText(html, "html"))

    try:
        with smtplib.SMTP(host, port) as server:
            server.ehlo()
            server.starttls()                    # upgrade to TLS
            server.login(user, password)
            server.sendmail(user, to_email, msg.as_string())
        return {"success": True}
    except smtplib.SMTPAuthenticationError:
        return {"success": False, "error": "Gmail auth failed — check EMAIL_USER and EMAIL_PASSWORD in .env"}
    except smtplib.SMTPException as e:
        return {"success": False, "error": f"SMTP error: {e}"}
    except Exception as e:
        return {"success": False, "error": str(e)}
