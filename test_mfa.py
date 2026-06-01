"""
test_mfa.py — Quick test of all MFA endpoints
Run AFTER starting the server:  python app.py

Usage:  python test_mfa.py
"""

import requests
import json

BASE = "http://localhost:5000/api"
SEP  = "─" * 52

def p(label, data):
    print(f"\n{'✅' if data.get('success') else '❌'}  {label}")
    print(json.dumps(data, indent=2))

def test():
    print(f"\n{'═'*52}")
    print("  SecureAuth — MFA Backend Test Suite")
    print(f"{'═'*52}")

    # 1. Health check
    print(f"\n{SEP}\n  Health check\n{SEP}")
    r = requests.get(f"{BASE}/health")
    p("GET /health", r.json())

    # 2. Register
    print(f"\n{SEP}\n  Register\n{SEP}")
    r = requests.post(f"{BASE}/auth/register", json={
        "name": "Rahul Sharma", "email": "rahul@test.com",
        "phone": "9876543210",  "password": "Test@1234"
    })
    p("POST /auth/register", r.json())

    # 3. Login (Factor 1)
    print(f"\n{SEP}\n  Login — Factor 1 (password)\n{SEP}")
    r = requests.post(f"{BASE}/auth/login", json={
        "email": "rahul@test.com", "password": "Test@1234"
    })
    login_data = r.json()
    p("POST /auth/login", login_data)
    temp_token = login_data.get("token", "")

    # 4. Setup TOTP
    print(f"\n{SEP}\n  TOTP setup\n{SEP}")
    r = requests.post(f"{BASE}/auth/setup-totp", json={"email": "rahul@test.com"})
    totp_data = r.json()
    p("POST /auth/setup-totp", totp_data)
    secret = totp_data.get("secret", "")

    # 5. Generate a TOTP code and verify it
    if secret:
        print(f"\n{SEP}\n  Verify TOTP (Factor 2)\n{SEP}")
        import sys, os
        sys.path.insert(0, os.path.dirname(__file__))

        # We need app context for crypto — simulate it directly
        import base64, hmac as hmac_lib, hashlib, struct, time as t

        def quick_totp(sec):
            key = base64.b32decode(sec.upper(), casefold=True)
            ctr = int(t.time()) // 30
            msg = struct.pack(">Q", ctr)
            mac = hmac_lib.new(key, msg, hashlib.sha1).digest()
            off = mac[-1] & 0x0F
            trunc = struct.unpack(">I", mac[off:off+4])[0] & 0x7FFFFFFF
            return str(trunc % 1_000_000).zfill(6)

        code = quick_totp(secret)
        print(f"\n  Generated TOTP code: {code}")

        # Confirm TOTP setup
        r = requests.post(f"{BASE}/auth/confirm-totp", json={
            "email": "rahul@test.com", "code": code
        })
        p("POST /auth/confirm-totp", r.json())

        # Re-login to get fresh token
        r = requests.post(f"{BASE}/auth/login", json={
            "email": "rahul@test.com", "password": "Test@1234"
        })

        # Verify TOTP → get final JWT
        code = quick_totp(secret)
        r = requests.post(f"{BASE}/auth/verify-otp", json={
            "email": "rahul@test.com", "code": code, "method": "totp"
        })
        verify_data = r.json()
        p("POST /auth/verify-otp (TOTP)", verify_data)
        jwt_token = verify_data.get("token", "")

        # 6. Validate JWT via /me
        if jwt_token:
            print(f"\n{SEP}\n  Validate JWT → /me\n{SEP}")
            r = requests.get(f"{BASE}/auth/me",
                headers={"Authorization": f"Bearer {jwt_token}"})
            p("GET /auth/me", r.json())

    # 7. Send email OTP (demo mode)
    print(f"\n{SEP}\n  Email OTP (demo mode)\n{SEP}")
    r = requests.post(f"{BASE}/auth/send-otp", json={
        "email": "rahul@test.com", "method": "email"
    })
    otp_data = r.json()
    p("POST /auth/send-otp (email)", otp_data)

    if otp_data.get("otp_demo"):
        r = requests.post(f"{BASE}/auth/verify-otp", json={
            "email": "rahul@test.com",
            "code":  otp_data["otp_demo"],
            "method": "email"
        })
        p("POST /auth/verify-otp (email)", r.json())

    # 8. Wrong password test
    print(f"\n{SEP}\n  Security: wrong password\n{SEP}")
    r = requests.post(f"{BASE}/auth/login", json={
        "email": "rahul@test.com", "password": "wrongpassword"
    })
    p("POST /auth/login (wrong pw)", r.json())

    print(f"\n{'═'*52}")
    print("  Tests complete.")
    print(f"{'═'*52}\n")

if __name__ == "__main__":
    test()
