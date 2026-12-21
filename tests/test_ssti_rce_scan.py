"""Stage module: SSTI-to-RCE must return a computed product, not template text."""

import asyncio
import json
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from actions.web import rce as rce_action
from modules import ssti_rce_scan as ssti_rce
from modules.ssti_rce_scan import SSTIRCEScan
from state.manager import StateManager


def _state():
    tmpdir = Path(tempfile.mkdtemp())
    return StateManager(str(tmpdir / "run" / "lab.test"))


def _config(**module_cfg):
    return {
        "target": {"domain": "lab.test", "base_url": "http://lab.test"},
        "auth": {},
        "modules": {"ssti_rce_scan": module_cfg},
        "paths": {},
        "waf": {"block_codes": [429, 503]},
    }


def _add_get_point(state, url="http://lab.test/greet?name=hello",
                   param="name"):
    state.add_asset("parameter", f"parameter:{url}:{param}", param,
                    confidence="FIRM", sources=["test"],
                    attrs={"url": url, "method": "GET"})


def _value_from_request(url, data):
    parsed = urlparse(url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    if "name" in query:
        return query["name"][0]
    if data:
        try:
            payload = json.loads(data)
        except (TypeError, ValueError):
            payload = {}
        if isinstance(payload, dict) and "name" in payload:
            return str(payload["name"])
    return ""


class _FakeHTTP:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    async def __call__(self, url, method="GET", headers=None, data=None,
                       output="full", follow_redirects=False, timeout=15,
                       identity=None, **kwargs):
        self.calls.append({
            "url": url, "method": method, "headers": dict(headers or {}),
            "data": data, "identity": identity,
        })
        value = _value_from_request(url, data)
        body = self.handler(url, method, value, headers or {})
        if isinstance(body, dict):
            body.setdefault("status", 200)
            body.setdefault("url", url)
            body.setdefault("body", "")
            return body
        return {"status": 200, "body": str(body), "url": url}


@pytest.fixture
def fixed_challenge(monkeypatch):
    monkeypatch.setattr(rce_action, "_challenge", lambda: (13, 17, 221))


def test_template_chain_computing_product_is_critical(
        monkeypatch, fixed_challenge):
    state = _state()
    _add_get_point(state)

    def handler(url, method, value, headers):
        if "cycler" in value and "echo $((13*17))" in value:
            return "Hello 221\n"
        return "Hello world"

    fake = _FakeHTTP(handler)
    monkeypatch.setattr(ssti_rce, "curl", fake)

    result = asyncio.run(SSTIRCEScan(state, _config()).run())

    assert result == "done"
    findings = state.findings["findings"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["verified"] is True
    assert finding["confidence"] == "CONFIRMED"
    assert finding["severity"] == "CRITICAL"
    assert finding["category"] == "Remote Code Execution"
    assert finding["cwe"] == ["CWE-94"]
    assert finding["verification"]["engine"] == "jinja2-cycler"
    assert finding["verification"]["computed"] == 221
    assert "13*17" not in finding["description"]
    assert "echo $((13*17))" in finding["verification"]["payload"]


def test_reflected_template_payload_is_not_execution(
        monkeypatch, fixed_challenge):
    state = _state()
    _add_get_point(state)

    fake = _FakeHTTP(
        lambda url, method, value, headers: f"Hello {value}")
    monkeypatch.setattr(ssti_rce, "curl", fake)

    result = asyncio.run(SSTIRCEScan(state, _config()).run())

    assert result == "done"
    assert state.findings["findings"] == []


def test_json_body_point_is_probed(monkeypatch, fixed_challenge):
    state = _state()
    url = "http://lab.test/api/greet"
    state.add_asset(
        "api_endpoint", f"api_endpoint:{url}", url,
        confidence="FIRM", sources=["test"],
        attrs={"methods": ["POST"], "params": ["body:name"]})

    def handler(url, method, value, headers):
        assert method == "POST"
        assert headers.get("Content-Type") == "application/json"
        if "cycler" in value and "echo $((13*17))" in value:
            return json.dumps({"output": "221"})
        return json.dumps({"output": "ok"})

    fake = _FakeHTTP(handler)
    monkeypatch.setattr(ssti_rce, "curl", fake)

    result = asyncio.run(SSTIRCEScan(state, _config()).run())

    assert result == "done"
    findings = state.findings["findings"]
    assert len(findings) == 1
    assert findings[0]["verification"]["location"] == "body"
    assert findings[0]["verification"]["method_http"] == "POST"
    assert any(c["method"] == "POST" and c["data"] for c in fake.calls)


def test_verified_identity_is_used_for_protected_endpoint(
        monkeypatch, fixed_challenge):
    state = _state()
    url = "http://lab.test/admin/greet?name=hello"
    _add_get_point(state, url=url)

    def handler(url, method, value, headers):
        if urlparse(url).path == "/me":
            return {"status": 200, "body": '{"user":"admin"}', "url": url}
        if headers.get("Authorization") != "Bearer lab-token":
            return {"status": 401, "body": "unauthorized", "url": url}
        if "cycler" in value and "echo $((13*17))" in value:
            return {"status": 200, "body": "221", "url": url}
        return {"status": 200, "body": "ok", "url": url}

    fake = _FakeHTTP(handler)
    monkeypatch.setattr(ssti_rce, "curl", fake)
    monkeypatch.setattr("core.auth_harness.curl", fake)

    config = _config(require_identity=True)
    config["auth"] = {"identities": [{
        "name": "admin",
        "bearer_token": "lab-token",
        "verify_url": "http://lab.test/me",
        "success_marker": "admin",
    }]}

    result = asyncio.run(SSTIRCEScan(state, config).run())

    assert result == "done"
    findings = state.findings["findings"]
    assert len(findings) == 1
    assert findings[0]["verification"]["identity"] == "admin"
    protected = [c for c in fake.calls
                 if urlparse(c["url"]).path == "/admin/greet"]
    assert protected
    assert all(c["identity"] == "admin" for c in protected)
    assert all(c["headers"].get("Authorization") == "Bearer lab-token"
               for c in protected)


def test_unreachable_baseline_does_not_file(monkeypatch):
    state = _state()
    _add_get_point(state)

    async def fake(url, **kwargs):
        return {"status": 0, "body": "", "error": "deadline_exceeded"}

    monkeypatch.setattr(ssti_rce, "curl", fake)

    assert asyncio.run(SSTIRCEScan(state, _config()).run()) == "done"
    assert state.findings["findings"] == []


def test_disabled_and_require_identity_skip(monkeypatch):
    state = _state()
    _add_get_point(state)
    assert asyncio.run(
        SSTIRCEScan(state, _config(enabled=False)).run()) == "skipped"
    assert any(s["module_id"] == "ssti_rce_scan"
               for s in state.module["skipped"])

    state2 = _state()
    _add_get_point(state2)
    assert asyncio.run(
        SSTIRCEScan(state2, _config(require_identity=True)).run()) == "skipped"
    assert state2.findings["findings"] == []
