"""Causal-chain lab twin: leaked JWT + alg=none admin replay.

GET /api/leak returns an HS256 JWT. GET /api/admin accepts the valid token
(200 admin body) and rejects anonymous (401). In vuln mode an unsigned
alg=none JWT with the same payload is also accepted; in fixed mode it is
rejected like anonymous. The real auth.jwt.detect -> auth.jwt.none_alg
causal chain proves escalation only on the vulnerable twin.
"""

import base64
import hashlib
import hmac
import json
import os

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI()
MODE = os.environ.get("TWIN_MODE", "vuln")
SECRET = b"lab-server-secret-not-weak"
ADMIN_BODY = {"role": "admin", "access": "granted", "marker": "LAB-ADMIN-OK"}
DENIED_BODY = {"error": "unauthorized"}


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _valid_token() -> str:
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"},
                                separators=(",", ":")).encode())
    payload = _b64url(json.dumps({"sub": "admin", "role": "admin"},
                                 separators=(",", ":")).encode())
    signing = f"{header}.{payload}"
    sig = hmac.new(SECRET, signing.encode(), hashlib.sha256).digest()
    return f"{signing}.{_b64url(sig)}"


VALID_TOKEN = _valid_token()


def _decode(part: str) -> dict:
    try:
        padded = part + "=" * (-len(part) % 4)
        return json.loads(base64.urlsafe_b64decode(padded))
    except Exception:
        return {}


def _accepts(token: str) -> bool:
    if not token:
        return False
    parts = token.split(".")
    if len(parts) != 3:
        return False
    header = _decode(parts[0])
    payload = _decode(parts[1])
    if not header or not payload:
        return False
    alg = header.get("alg")
    if alg == "HS256":
        signing = f"{parts[0]}.{parts[1]}"
        expected = _b64url(
            hmac.new(SECRET, signing.encode(), hashlib.sha256).digest())
        return hmac.compare_digest(parts[2], expected)
    if alg == "none" and MODE == "vuln":
        return parts[2] == "" and payload.get("role") == "admin"
    return False


@app.get("/")
async def root():
    return {"twin": "causal", "mode": MODE}


@app.get("/api/leak")
async def leak():
    return {"token": VALID_TOKEN}


@app.get("/api/admin")
async def admin(request: Request):
    auth = request.headers.get("authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    if _accepts(token):
        return JSONResponse(ADMIN_BODY)
    return JSONResponse(DENIED_BODY, status_code=401)
