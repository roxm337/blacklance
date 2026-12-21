"""SSTI twin: user input compiled as a Jinja2 template (vuln) vs variable (fixed).

``TWIN_MODE=vuln`` renders ``Template("Hello " + value).render()`` so a
Jinja2 object-walk chain reaches ``os.popen`` and executes the shell canary.

``TWIN_MODE=fixed`` renders ``Template("Hello {{ value }}").render(value=...)``:
the value is data, never template source, so no chain evaluates.

Loopback lab only. Run directly:
    TWIN_MODE=vuln python -m benchmarks.labs.ssti_rce_twin --port 8541
"""

from __future__ import annotations

import argparse
import asyncio
import os

from aiohttp import web
from jinja2 import Template

MODE = os.environ.get("TWIN_MODE", "vuln")
assert MODE in ("vuln", "fixed"), "TWIN_MODE must be vuln|fixed"

TOKEN = "lab-token"


def _render(value: str) -> str:
    if MODE == "vuln":
        return Template("Hello " + value).render()
    return Template("Hello {{ value }}").render(value=value)


async def _safe_render(value: str) -> tuple[int, str]:
    try:
        return 200, await asyncio.to_thread(_render, value)
    except Exception as exc:
        return 500, f"{type(exc).__name__}: {exc}"


def _bearer_ok(request: web.Request) -> bool:
    return request.headers.get("Authorization", "") == f"Bearer {TOKEN}"


async def health(request: web.Request) -> web.Response:
    return web.json_response({"ok": True, "mode": MODE})


async def me(request: web.Request) -> web.Response:
    if not _bearer_ok(request):
        return web.json_response({"error": "login required"}, status=401)
    return web.json_response({"user": "admin", "mode": MODE})


async def greet(request: web.Request) -> web.Response:
    value = request.query.get("name", "world")
    status, body = await _safe_render(value)
    return web.Response(status=status, text=body, content_type="text/plain")


async def api_greet(request: web.Request) -> web.Response:
    try:
        payload = await request.json()
    except (ValueError, TypeError):
        payload = {}
    value = str(payload.get("name") or "world") if isinstance(payload, dict) else "world"
    status, body = await _safe_render(value)
    return web.json_response({"output": body}, status=status)


async def admin_greet(request: web.Request) -> web.Response:
    if not _bearer_ok(request):
        return web.json_response({"error": "login required"}, status=401)
    value = request.query.get("name", "world")
    status, body = await _safe_render(value)
    return web.Response(status=status, text=body, content_type="text/plain")


def build_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/health", health)
    app.router.add_get("/me", me)
    app.router.add_get("/greet", greet)
    app.router.add_post("/api/greet", api_greet)
    app.router.add_get("/admin/greet", admin_greet)
    return app


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="SSTI RCE twin lab")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8541)
    args = parser.parse_args(argv)
    web.run_app(build_app(), host=args.host, port=args.port, print=None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
