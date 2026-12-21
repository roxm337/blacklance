"""Deserialization twin: unsafe pickle/PHP/Java sinks (vuln) vs inert parser (fixed).

``TWIN_MODE=vuln``:
- GET /load?data=... decodes base64 pickle, PHP or Java values and returns
  parser errors for malformed copies;
- POST /api/load {"data": ...} is the Python-pickle-only endpoint;
- a pickle whose ``__reduce__`` runs ``sleep`` actually sleeps.

``TWIN_MODE=fixed`` accepts the same requests but never deserializes them,
returns no parser errors, and never executes the pickle reducer.

Loopback lab only. Run directly:
    TWIN_MODE=vuln python -m benchmarks.labs.deserialization_twin --port 8531
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import os
import pickle
import re

from aiohttp import web

MODE = os.environ.get("TWIN_MODE", "vuln")
assert MODE in ("vuln", "fixed"), "TWIN_MODE must be vuln|fixed"

_JAVA_MAGIC = b"\xac\xed\x00\x05"
_JAVA_VALID = b"\xac\xed\x00\x05\x74\x00\x03bhs"
_PY_MAGICS = (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")
_PHP_VALID = 'a:1:{s:5:"probe";s:3:"bhs";}'
_PHP_SHAPE = re.compile(r"(?:^|[;{])(?:[Osia]:\d+:|a:\d+:\{)")


def _maybe_b64(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except Exception:
        return b""


def _handle_pickle(raw: bytes) -> tuple[int, str]:
    try:
        pickle.loads(raw)
    except Exception as exc:  # parser-specific marker the detector needs
        return 500, f"pickle.UnpicklingError: {exc}"
    return 200, "ok"


def _handle(value: str, *, pickle_only: bool) -> tuple[int, str]:
    if MODE == "fixed":
        return 200, "ok"
    raw = _maybe_b64(value)
    if raw.startswith(_PY_MAGICS):
        return _handle_pickle(raw)
    if pickle_only:
        return 200, "ok"
    if raw.startswith(_JAVA_MAGIC):
        if raw == _JAVA_VALID:
            return 200, "ok"
        return 500, "java.io.StreamCorruptedException: invalid stream header"
    if _PHP_SHAPE.search(value):
        if value == _PHP_VALID:
            return 200, "ok"
        return 500, "Warning: unserialize(): Error at offset 4 of 24 bytes"
    return 200, "ok"


async def health(request: web.Request) -> web.Response:
    return web.json_response({"ok": True, "mode": MODE})


async def load(request: web.Request) -> web.Response:
    value = request.query.get("data", "")
    status, body = await asyncio.to_thread(_handle, value, pickle_only=False)
    return web.Response(status=status, text=body, content_type="text/plain")


async def api_load(request: web.Request) -> web.Response:
    try:
        payload = await request.json()
    except (ValueError, TypeError):
        payload = {}
    value = str(payload.get("data") or "") if isinstance(payload, dict) else ""
    status, body = await asyncio.to_thread(_handle, value, pickle_only=True)
    return web.json_response({"output": body}, status=status)


def build_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/health", health)
    app.router.add_get("/load", load)
    app.router.add_post("/api/load", api_load)
    return app


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Deserialization twin lab")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8531)
    args = parser.parse_args(argv)
    web.run_app(build_app(), host=args.host, port=args.port, print=None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
