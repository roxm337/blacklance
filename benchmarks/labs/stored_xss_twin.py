"""Stored-XSS twin: GET renders stored feedback raw (vuln) or escaped (fixed).

TWIN_MODE=vuln returns the stored value in an HTML response unchanged, so a
submitted <img onerror=...> tag survives. TWIN_MODE=fixed HTML-escapes every
stored value; storage works correctly and no stored reflection exists.
"""

import html
import os

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

app = FastAPI()
MODE = os.environ.get("TWIN_MODE", "vuln")
STORE: list[str] = []


@app.get("/")
async def root():
    return {"twin": "stored-xss", "mode": MODE}


@app.post("/api/Feedbacks")
async def create_feedback(request: Request):
    try:
        data = await request.json()
    except Exception:
        data = {}
    if isinstance(data, dict):
        for key in ("comment", "message", "text", "content"):
            value = data.get(key)
            if isinstance(value, str) and value:
                STORE.append(value)
    return {"status": "created"}


@app.get("/api/Feedbacks", response_class=HTMLResponse)
async def list_feedbacks():
    if MODE == "fixed":
        items = "".join(f"<div>{html.escape(v)}</div>" for v in STORE)
    else:
        items = "".join(f"<div>{v}</div>" for v in STORE)
    return HTMLResponse(
        f"<html><body><h1>Feedback</h1>{items}</body></html>",
        headers={"Content-Type": "text/html; charset=utf-8"},
    )
