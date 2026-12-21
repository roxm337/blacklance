"""Command-injection twin: shell interpolation (vuln) vs argv execution (fixed).

``TWIN_MODE=vuln``:
- GET /ping?host=... runs ``echo <host>`` through ``/bin/sh``;
- POST /api/run {"command": ...} runs ``echo <command>`` through ``/bin/sh``;
- GET /admin/diag?cmd=... (Bearer lab-token) runs ``echo <cmd>`` through sh.

``TWIN_MODE=fixed`` runs the same echo with an argv vector and no shell, so
shell metacharacters stay literal and no arithmetic product is computed.

Local lab only: binds to loopback and never touches target data. Run directly:
    TWIN_MODE=vuln python -m benchmarks.labs.command_injection_twin --port 8521
"""

from __future__ import annotations

import argparse
import asyncio
import os
import subprocess

from aiohttp import web

MODE = os.environ.get("TWIN_MODE", "vuln")
assert MODE in ("vuln", "fixed"), "TWIN_MODE must be vuln|fixed"

TOKEN = "lab-token"


def _run_echo(value: str) -> str:
    """Execute one echo locally; the vuln mode interpolates into a shell."""
    if MODE == "vuln":
        completed = subprocess.run(
            f"echo {value}", shell=True, capture_output=True, text=True,
            timeout=20)
    else:
        completed = subprocess.run(
            ["echo", value], capture_output=True, text=True, timeout=20)
    return (completed.stdout or "") + (completed.stderr or "")


async def _echo(value: str) -> str:
    return await asyncio.to_thread(_run_echo, value)


def _bearer_ok(request: web.Request) -> bool:
    return request.headers.get("Authorization", "") == f"Bearer {TOKEN}"


async def health(request: web.Request) -> web.Response:
    return web.json_response({"ok": True, "mode": MODE})


async def me(request: web.Request) -> web.Response:
    if not _bearer_ok(request):
        return web.json_response({"error": "login required"}, status=401)
    return web.json_response({"user": "admin", "mode": MODE})


async def ping(request: web.Request) -> web.Response:
    value = request.query.get("host", "127.0.0.1")
    return web.Response(text=await _echo(value), content_type="text/plain")


async def api_run(request: web.Request) -> web.Response:
    try:
        payload = await request.json()
    except (ValueError, TypeError):
        payload = {}
    value = str(payload.get("command") or "status") if isinstance(payload, dict) else "status"
    return web.json_response({"output": await _echo(value)})


async def admin_diag(request: web.Request) -> web.Response:
    if not _bearer_ok(request):
        return web.json_response({"error": "login required"}, status=401)
    value = request.query.get("cmd", "status")
    return web.Response(text=await _echo(value), content_type="text/plain")


def build_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/health", health)
    app.router.add_get("/me", me)
    app.router.add_get("/ping", ping)
    app.router.add_post("/api/run", api_run)
    app.router.add_get("/admin/diag", admin_diag)
    return app


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Command-injection twin lab")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8521)
    args = parser.parse_args(argv)
    web.run_app(build_app(), host=args.host, port=args.port, print=None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
