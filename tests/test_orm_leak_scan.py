"""Stage module: ORM filter leak boolean differential, no value extraction."""

import asyncio
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from modules import orm_leak_scan as orm
from modules.orm_leak_scan import ORMLeakScan
from state.manager import StateManager


def _state():
    tmpdir = Path(tempfile.mkdtemp())
    state = StateManager(str(tmpdir / "run" / "lab.test"))
    url = "http://lab.test/api/users"
    state.add_asset("api_endpoint", f"api_endpoint:{url}", url,
                    confidence="FIRM", sources=["test"],
                    attrs={"methods": ["GET"]})
    return state


def _config(**module_cfg):
    return {
        "target": {"domain": "lab.test", "base_url": "http://lab.test"},
        "auth": {},
        "modules": {"orm_leak_scan": module_cfg},
        "paths": {},
        "waf": {"block_codes": [429, 503]},
    }


ROWS = [{"id": 1, "email": "a@lab.test",
         "password_hash": "$2b$12$abcdefgh"}]


class _FakeHTTP:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    async def __call__(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        return self.handler(url, kwargs)


def _django_filter(url, rows=ROWS):
    parsed = urlparse(url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    value = query.get("q", [""])[0]
    if not value:
        return rows
    if "__" not in value or "=" not in value:
        return rows
    expr, expected = value.split("=", 1)
    field, operator = expr.rsplit("__", 1)
    if field not in rows[0]:
        return rows
    if operator == "regex":
        import re
        return [r for r in rows if re.search(expected, str(r.get(field, "")))]
    if operator == "startswith":
        return [r for r in rows if str(r.get(field, "")).startswith(expected)]
    return rows


def test_sensitive_field_predicate_differential_is_confirmed(monkeypatch):
    state = _state()
    fake = _FakeHTTP(lambda url, kw: {"status": 200,
                                      "body": __import__("json").dumps(
                                          {"data": _django_filter(url)})})
    monkeypatch.setattr(orm, "curl", fake)

    assert asyncio.run(ORMLeakScan(state, _config(max_surfaces=1)).run()) == "done"
    findings = state.findings["findings"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["verified"] is True
    assert finding["confidence"] == "CONFIRMED"
    assert finding["severity"] == "HIGH"
    assert finding["category"] == "ORM Filter Leak"
    assert finding["verification"]["method"] == "orm_filter_predicate_differential"
    assert finding["verification"]["field"] == "password_hash"
    assert finding["verification"]["syntax"] == "django_regex"
    assert finding["verification"]["true_rows"] == 1
    assert finding["verification"]["false_rows"] == 0


def test_fixed_filter_ignores_sensitive_field(monkeypatch):
    state = _state()
    fake = _FakeHTTP(lambda url, kw: {"status": 200,
                                      "body": __import__("json").dumps(
                                          {"data": ROWS})})
    monkeypatch.setattr(orm, "curl", fake)

    assert asyncio.run(ORMLeakScan(state, _config(max_surfaces=1)).run()) == "done"
    assert state.findings["findings"] == []


def test_empty_baseline_does_not_prove(monkeypatch):
    state = _state()
    fake = _FakeHTTP(lambda url, kw: {"status": 200, "body": '{"data": []}'})
    monkeypatch.setattr(orm, "curl", fake)

    assert asyncio.run(ORMLeakScan(state, _config(max_surfaces=1)).run()) == "done"
    assert state.findings["findings"] == []


def test_non_sensitive_filter_is_not_flagged_by_default(monkeypatch):
    state = _state()

    def handler(url, kw):
        parsed = urlparse(url)
        value = parse_qs(parsed.query).get("q", [""])[0]
        if value.startswith("email__regex=^.*"):
            rows = ROWS
        elif value.startswith("email__regex=^zzabsent"):
            rows = []
        else:
            rows = ROWS
        return {"status": 200, "body": __import__("json").dumps({"data": rows})}

    monkeypatch.setattr(orm, "curl", _FakeHTTP(handler))
    assert asyncio.run(ORMLeakScan(state, _config(max_surfaces=1)).run()) == "done"
    assert state.findings["findings"] == []

    state2 = _state()
    assert asyncio.run(ORMLeakScan(
        state2, _config(max_surfaces=1, sensitive_fields=["email"])).run()) == "done"
    assert state2.findings["findings"]


def test_identity_headers_are_used_for_protected_collection(monkeypatch):
    state = _state()

    def handler(url, kw):
        if urlparse(url).path == "/me":
            return {"status": 200, "body": '{"user":"admin"}', "url": url}
        if (kw.get("headers") or {}).get("Authorization") != "Bearer lab-token":
            return {"status": 401, "body": "unauthorized", "url": url}
        return {"status": 200, "body": __import__("json").dumps(
            {"data": _django_filter(url)}), "url": url}

    fake = _FakeHTTP(handler)
    monkeypatch.setattr(orm, "curl", fake)
    monkeypatch.setattr("core.auth_harness.curl", fake)

    config = _config(max_surfaces=1, require_identity=True)
    config["auth"] = {"identities": [{
        "name": "admin", "bearer_token": "lab-token",
        "verify_url": "http://lab.test/me", "success_marker": "admin",
    }]}

    assert asyncio.run(ORMLeakScan(state, config).run()) == "done"
    findings = state.findings["findings"]
    assert len(findings) == 1
    assert findings[0]["verification"]["identity"] == "admin"
    protected = [c for c in fake.calls
                 if urlparse(c["url"]).path == "/api/users"]
    assert protected
    assert all(c.get("identity") == "admin" for c in protected)
    assert all(c["headers"].get("Authorization") == "Bearer lab-token"
               for c in protected)


def test_disabled_skips(monkeypatch):
    state = _state()
    assert asyncio.run(ORMLeakScan(
        state, _config(enabled=False)).run()) == "skipped"
    assert any(s["module_id"] == "orm_leak_scan"
               for s in state.module["skipped"])
