"""SSRF redirect-loop twin: response-leaking fetch (vuln) vs inert (fixed).

``TWIN_MODE=vuln`` fetches the URL query parameter, manually following every
3xx Location (including 305-310) and returns the final response body, so a
redirect loop ending in a canary body is exposed to the scanner.

``TWIN_MODE=fixed`` never fetches the supplied URL and returns a fixed JSON
response.

Loopback lab only. Run directly:
    TWIN_MODE=vuln python -m benchmarks.labs.ssrf_redirect_twin --port 8581
"""

from __future__ import annotations

import argparse
import os
from urllib.parse import urljoin

from aiohttp import web, ClientSession, ClientTimeout

MODE = os.environ.get("TWIN_MODE", "vuln")
assert MODE in ("vuln", "fixed"), "TWIN_MODE must be vuln|fixed"


async def _follow(url: str) -> tuple[int, str, int]:
    hops = 0
    current = url
    timeout = ClientTimeout(total=10)
    async with ClientSession(timeout=timeout) as session:
        while hops < 20:
            async with session.get(current, allow_redirects=False) as resp:
                body = await resp.text()
                if 300 <= resp.status < 400 and resp.headers.get("Location"):
                    current = urljoin(current, resp.headers["Location"])
                    hops += 1
                    continue
                return resp.status, body, hops
    return 0, "", hops


async def health(request: web.Request) -> web.Response:
    return web.json_response({"ok": True, "mode": MODE})


async def fetch(request: web.Request) -> web.Response:
    if MODE == "fixed":
        return web.json_response({"ok": True})
    url = str(request.query.get("url") or "")
    if not url.startswith(("http://", "https://")):
        return web.json_response({"error": "url required"}, status=400)
    try:
        status, body, hops = await _follow(url)
    except Exception as exc:
        return web.json_response({"error": str(exc)}, status=502)
    return web.json_response({"status": status, "hops": hops, "body": body})


def build_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/health", health)
    app.router.add_get("/fetch", fetch)
    return app


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="SSRF redirect-loop twin")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8581)
    args = parser.parse_args(argv)
    web.run_app(build_app(), host=args.host, port=args.port, print=None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
