"""7.9 — POST/JSON injection paths for xss/sqli/ssti/nosql/ssrf.

Before this, the stage modules filtered probe points to GET only. These tests
pin the shared `point_request()` body builder and one body-vector proof per
module.
"""

import asyncio
import json
import tempfile
from pathlib import Path

import modules.nosql_scan as nosql_module
import modules.sqli_scan as sqli_module
import modules.ssti_scan as ssti_module
import modules.xss_scan as xss_module
from core.probe_targets import iter_probe_points, point_request
from modules.nosql_scan import BASELINE_VALUE, NoSQLScan
from modules.sqli_scan import SQLiScan
from modules.ssti_scan import SSTIScan
from modules.xss_scan import XSSScan
from state.manager import StateManager


def _state():
    return StateManager(str(Path(tempfile.mkdtemp()) / "t.test"))


def _body_point():
    state = _state()
    state.add_asset(
        "api_endpoint", "api_endpoint:https://t.test/api/profile",
        "https://t.test/api/profile", confidence="FIRM", sources=["test"],
        attrs={"methods": ["POST"], "params": ["body:bio"]})
    return state, iter_probe_points(
        state, "https://t.test", "t.test")


def _config(module, extra=None):
    return {"target": {"domain": "t.test", "base_url": "https://t.test"},
            "modules": {module: dict(extra or {})}}


# ── shared builder ──────────────────────────────────────────────

def test_point_request_builds_json_body_for_body_points():
    req = point_request({"url": "https://t.test/api/profile",
                         "param": "bio", "method": "POST",
                         "json_body": ["bio", "name"]}, "<svg>")
    assert req["location"] == "body"
    assert req["method"] == "POST"
    assert req["headers"] == {"Content-Type": "application/json"}
    body = json.loads(req["data"])
    assert body == {"bio": "<svg>", "name": "1"}


def test_point_request_keeps_query_and_path_injection():
    req = point_request({"url": "https://t.test/api/{id}?q=1",
                         "param": "id", "method": "GET"}, "x")
    assert req["location"] == "path"
    assert req["url"].endswith("/api/x?q=1")
    assert req["data"] == ""

    req = point_request({"url": "https://t.test/search?q=1",
                         "param": "q", "method": "POST"}, "x")
    assert req["location"] == "query"
    assert req["method"] == "POST"
    assert "q=x" in req["url"]


# ── XSS ─────────────────────────────────────────────────────────

def test_xss_scan_tests_post_json_body_point(monkeypatch):
    state, points = _body_point()
    body_points = [p for p in points if p["param"] == "bio"]
    assert body_points
    point = body_points[0]
    assert point["method"] == "POST"
    assert point["json_body"] == ["bio"]

    async def fake_curl(url, **kwargs):
        data = kwargs.get("data") or "{}"
        value = json.loads(data).get("bio", "")
        if str(value).startswith("osintxss"):
            return {"status": 200, "body": f"echo:{value}"}
        return {"status": 200, "body": f"<p>{value}</p>"}

    monkeypatch.setattr(xss_module, "curl", fake_curl)
    module = XSSScan(state, _config("xss_scan"))
    assert point in module._candidate_injection_points()
    finding = asyncio.run(module._test_reflected_xss(point, False))
    assert finding is not None
    assert finding["confidence"] == "FIRM"
    assert "JSON body" in finding["evidence"]


# ── SSTI ────────────────────────────────────────────────────────

def test_ssti_scan_tests_post_json_body_point(monkeypatch):
    state, points = _body_point()
    point = next(p for p in points if p["param"] == "bio")

    async def fake_curl(url, **kwargs):
        assert kwargs.get("method") == "POST"
        value = json.loads(kwargs.get("data") or "{}").get("bio", "")
        if value == ssti_module.CONTROL_STRING:
            return {"status": 200, "body": f"echo:{value}"}
        return {"status": 200, "body": "49 49 49"}

    monkeypatch.setattr(ssti_module, "curl", fake_curl)
    module = SSTIScan(state, _config(
        "ssti_scan", {"waf_adaptive": False}))
    assert asyncio.run(module._test_point(point, error_based=False)) is True
    findings = state.findings["findings"]
    assert findings and "Server-Side Template Injection" in findings[0]["title"]


# ── NoSQL ───────────────────────────────────────────────────────

def test_nosql_scan_tests_post_json_body_operator(monkeypatch):
    state, _ = _body_point()

    async def fake_curl(url, **kwargs):
        assert kwargs.get("method") == "POST"
        body = json.loads(kwargs.get("data") or "{}")
        value = body.get("bio")
        if value == BASELINE_VALUE:
            return {"status": 200, "body": '{"data": []}'}
        if isinstance(value, dict):
            return {"status": 200,
                    "body": '{"data": [{"id": 1}, {"id": 2}]}'}
        return {"status": 200, "body": '{"data": []}'}

    monkeypatch.setattr(nosql_module, "curl", fake_curl)
    module = NoSQLScan(state, _config("nosql_scan"))
    assert asyncio.run(module.run()) == "done"
    findings = state.findings["findings"]
    assert findings and findings[0]["category"] == "NoSQL Injection"
    assert "JSON body POST" in findings[0]["evidence"][0]


# ── SQLi (sqlmap body target) ───────────────────────────────────

def test_sqli_scan_passes_json_body_target_to_sqlmap(monkeypatch):
    state, _ = _body_point()
    calls = []

    async def fake_sqlmap(url, **kwargs):
        calls.append((url, kwargs))
        return {"available": True, "results": [
                    {"url": url, "evidence": "POST parameter 'bio' is vulnerable"}],
                "stdout": "", "stderr": "", "exit_code": 0, "oast": False}

    monkeypatch.setattr(sqli_module, "tool_available", lambda name: True)
    monkeypatch.setattr(sqli_module, "sqlmap_scan", fake_sqlmap)
    module = SQLiScan(state, _config("sqli_scan", {"escalate": False}))
    assert asyncio.run(module.run()) == "done"

    assert len(calls) == 1
    url, kwargs = calls[0]
    assert url == "https://t.test/api/profile"
    assert kwargs["method"] == "POST"
    assert json.loads(kwargs["data"]) == {"bio": "*"}
    assert "Content-Type: application/json" in kwargs["headers"]
    assert state.findings["findings"]


def test_sqlmap_scan_accepts_data_and_method(monkeypatch):
    import tools.external as external

    calls = []

    async def fake_run(args, timeout=120, stdin_data=""):
        calls.append(args)
        return {"stdout": "", "stderr": "", "exit_code": 0, "error": None}

    monkeypatch.setattr(external, "tool_available", lambda name: True)
    monkeypatch.setattr(external, "run_command", fake_run)
    asyncio.run(external.sqlmap_scan(
        "https://t.test/api/profile", data='{"bio":"*"}', method="POST"))
    args = calls[0]
    assert args[args.index("--data") + 1] == '{"bio":"*"}'
    assert args[args.index("--method") + 1] == "POST"


# ── SSRF ────────────────────────────────────────────────────────

def test_ssrf_scan_includes_post_json_url_field_points():
    state = _state()
    state.add_asset(
        "api_endpoint", "api_endpoint:https://t.test/api/fetch",
        "https://t.test/api/fetch", confidence="FIRM", sources=["test"],
        attrs={"methods": ["POST"], "params": ["body:url"]})
    module_import = __import__("modules.ssrf_scan", fromlist=["SSRFScan"])
    module = module_import.SSRFScan(state, _config("ssrf_scan"))
    points = module._candidate_points(module_import.SSRF_PARAMS)
    assert points and points[0]["method"] == "POST"
    assert points[0]["param"] == "url"
    assert points[0]["json_body"] == ["url"]
