"""ORM filter leak twin: sensitive-field filter (vuln) vs allowlisted field (fixed).

``TWIN_MODE=vuln`` accepts user-controlled field/operator filter expressions
(``q=password_hash__regex=^.*`` and ``filter[password_hash][$regex]=...``)
and filters the user collection on any field.

``TWIN_MODE=fixed`` only allows the non-sensitive ``email`` field; filters on
sensitive fields are ignored and the full collection is returned.

Loopback lab only. Run directly:
    TWIN_MODE=vuln python -m benchmarks.labs.orm_leak_twin --port 8561
"""

from __future__ import annotations

import argparse
import os
import re

from aiohttp import web

MODE = os.environ.get("TWIN_MODE", "vuln")
assert MODE in ("vuln", "fixed"), "TWIN_MODE must be vuln|fixed"

USERS = [
    {"id": 1, "email": "alice@lab.test", "name": "Alice",
     "password_hash": "$2b$12$abcdefghijklmnop"},
    {"id": 2, "email": "bob@lab.test", "name": "Bob",
     "password_hash": "$2b$12$qrstuvwxyz123456"},
]


def _filter_rows(request: web.Request) -> list:
    query = request.query
    field = operator = expected = ""
    if "q" in query:
        value = str(query.get("q") or "")
        if "__" in value and "=" in value:
            expr, expected = value.split("=", 1)
            field, operator = expr.rsplit("__", 1)
    else:
        for key, value in query.items():
            match = re.match(r"^filter\[([^\]]+)\]\[\$regex\]$", key)
            if match:
                field, operator, expected = match.group(1), "regex", str(value)
                break
    if not field:
        return USERS
    if MODE == "fixed" and field != "email":
        return USERS
    if field not in USERS[0]:
        return USERS
    if operator == "regex":
        try:
            pattern = re.compile(expected)
        except re.error:
            return []
        return [row for row in USERS if pattern.search(str(row.get(field, "")))]
    if operator == "startswith":
        return [row for row in USERS
                if str(row.get(field, "")).startswith(expected)]
    if operator == "icontains":
        return [row for row in USERS
                if expected.lower() in str(row.get(field, "")).lower()]
    return USERS


async def health(request: web.Request) -> web.Response:
    return web.json_response({"ok": True, "mode": MODE})


async def users(request: web.Request) -> web.Response:
    return web.json_response({"data": _filter_rows(request)})


def build_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/health", health)
    app.router.add_get("/api/users", users)
    return app


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="ORM leak twin lab")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8561)
    args = parser.parse_args(argv)
    web.run_app(build_app(), host=args.host, port=args.port, print=None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
