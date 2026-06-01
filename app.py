"""
SecureAuth — MFA Backend
========================
Flask REST API implementing Multi-Factor Authentication
Factors: Password (PBKDF2) + TOTP (RFC 6238) + SMS OTP (Fast2SMS) + Email OTP (SMTP)

Run:
    python app.py
    
API base: http://localhost:5000/api
"""

from flask import Flask
from config import Config
from routes.auth import auth_bp
from routes.health import health_bp
from middleware import add_cors

def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    # Register CORS headers on every response
    app.after_request(add_cors)

    # Register route blueprints
    app.register_blueprint(auth_bp,    url_prefix="/api/auth")
    app.register_blueprint(health_bp,  url_prefix="/api")

    return app


if __name__ == "__main__":
    app = create_app()
    print("\n" + "="*50)
    print("  SecureAuth MFA Backend — running")
    print("  http://localhost:5000")
    print("  Demo mode: users stored in memory (restart resets)")
    print("="*50 + "\n")
    app.run(debug=True, port=5000)
