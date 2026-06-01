"""middleware.py — CORS and other request/response hooks."""

def add_cors(response):
    """Allow the frontend (any origin in dev) to call this API."""
    response.headers["Access-Control-Allow-Origin"]  = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    return response
