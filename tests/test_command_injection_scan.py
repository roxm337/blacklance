"""Stage module: OS command injection is proven by computation, not echo.

The module shares the action oracle; these tests pin the seam that matters
for the scanner: query, path and JSON-body points all feed the same fetcher,
identity headers ride along, and a reflected payload never becomes a finding.
"""

import asyncio
import json
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from actions.web import rce as rce_action
from modules import command_injection_scan as ci
from modules.command_injection_scan import CommandInjectionScan
from state.manager import StateManager


def _state():
    tmpdir = Path(tempfile.mkdtemp())
    return StateManager(str(tmpdir / "run" / "lab.test"))


def _config(**module_cfg):
    return {
        "target": {"domain": "lab.test", "base_url": "http://lab.test"},
        "auth": {},
        "modules": {"command_injection_scan": module_cfg},
        "paths": {},
        "waf": {"block_codes": [429, 503]},
    }


def _add_get_point(state, url="http://lab.test/ping?host=1", param="host"):
    state.add_asset("parameter", f"parameter:{url}:{param}", param,
                    confidence="FIRM", sources=["test"],
                    attrs={"url": url, "method": "GET"})


def _value_from_request(url, data):
    parsed = urlparse(url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    if "host" in query:
        return query["host"][0]
    if "cmd" in query:
        return query["cmd"][0]
    if "command" in query:
        return query["command"][0]
    if data:
        try:
            payload = json.loads(data)
        except (TypeError, ValueError):
            payload = {}
        if isinstance(payload, dict) and "command" in payload:
            return str(payload["command"])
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
        result = self.handler(url, method, value, headers or {}, data or "")
        if isinstance(result, tuple) and len(result) == 2:
            delay, body = result
            if delay:
                await asyncio.sleep(delay)
        else:
            body = result
        if isinstance(body, dict):
            body.setdefault("status", 200)
            body.setdefault("url", url)
            body.setdefault("body", "")
            return body
        return {"status": 200, "body": str(body), "url": url}


@pytest.fixture
def fixed_challenge(monkeypatch):
    monkeypatch.setattr(rce_action, "_challenge", lambda: (13, 17, 221))


def test_output_based_command_injection_files_verified_critical(
        monkeypatch, fixed_challenge):
    state = _state()
    _add_get_point(state)

    def handler(url, method, value, headers, data):
        if "echo $((13*17))" in value:
            return "result: 221 done"
        return "nothing here"

    fake = _FakeHTTP(handler)
    monkeypatch.setattr(ci, "curl", fake)

    result = asyncio.run(
        CommandInjectionScan(state, _config(time_based=False)).run())

    assert result == "done"
    findings = state.findings["findings"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["verified"] is True
    assert finding["confidence"] == "CONFIRMED"
    assert finding["severity"] == "CRITICAL"
    assert finding["category"] == "OS Command Injection"
    assert finding["cwe"] == ["CWE-78"]
    assert "output-based" in finding["title"]
    assert finding["verification"]["computed"] == 221
    assert finding["verification"]["payload"].endswith("echo $((13*17))")


def test_reflected_payload_is_not_command_injection(
        monkeypatch, fixed_challenge):
    state = _state()
    _add_get_point(state)

    fake = _FakeHTTP(
        lambda url, method, value, headers, data: f"<pre>{value}</pre>")
    monkeypatch.setattr(ci, "curl", fake)

    result = asyncio.run(
        CommandInjectionScan(state, _config(time_based=False)).run())

    assert result == "done"
    assert state.findings["findings"] == []


def test_time_based_blind_injection_requires_two_slow_probes(
        monkeypatch, fixed_challenge):
    state = _state()
    _add_get_point(state)

    def handler(url, method, value, headers, data):
        if "sleep 0.05" in value:
            return 0.08, "ok"
        return 0.0, "ok"

    fake = _FakeHTTP(handler)
    monkeypatch.setattr(ci, "curl", fake)

    result = asyncio.run(
        CommandInjectionScan(
            state, _config(time_based=True, sleep_seconds=0.05)).run())

    assert result == "done"
    findings = state.findings["findings"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["verified"] is True
    assert finding["severity"] == "CRITICAL"
    assert "time-based blind" in finding["title"]
    assert finding["verification"]["method"] == (
        "command_injection_time_differential")
    assert len(finding["verification"]["probe_seconds"]) == 2


def test_json_body_point_is_probed_as_json(monkeypatch, fixed_challenge):
    state = _state()
    url = "http://lab.test/api/run"
    state.add_asset(
        "api_endpoint", f"api_endpoint:{url}", url,
        confidence="FIRM", sources=["test"],
        attrs={"methods": ["POST"], "params": ["body:command"]})

    def handler(url, method, value, headers, data):
        assert method == "POST"
        assert headers.get("Content-Type") == "application/json"
        payload = json.loads(data)
        if "echo $((13*17))" in str(payload.get("command")):
            return '{"output": "221"}'
        return '{"output": "ok"}'

    fake = _FakeHTTP(handler)
    monkeypatch.setattr(ci, "curl", fake)

    result = asyncio.run(
        CommandInjectionScan(state, _config(time_based=False)).run())

    assert result == "done"
    findings = state.findings["findings"]
    assert len(findings) == 1
    assert findings[0]["verification"]["location"] == "body"
    assert findings[0]["verification"]["method_http"] == "POST"
    assert any(call["method"] == "POST" and call["data"] for call in fake.calls)


def test_verified_identity_is_used_for_protected_endpoint(
        monkeypatch, fixed_challenge):
    state = _state()
    url = "http://lab.test/admin/diag?cmd=status"
    state.add_asset("parameter", f"parameter:{url}:cmd", "cmd",
                    confidence="FIRM", sources=["test"],
                    attrs={"url": url, "method": "GET"})

    def handler(url, method, value, headers, data):
        if urlparse(url).path == "/me":
            return {"status": 200, "body": '{"user":"admin"}', "url": url}
        auth = str(headers.get("Authorization") or "")
        if auth != "Bearer lab-token":
            return {"status": 401, "body": "unauthorized", "url": url}
        if "echo $((13*17))" in value:
            return {"status": 200, "body": "221", "url": url}
        return {"status": 200, "body": "ok", "url": url}

    fake = _FakeHTTP(handler)
    monkeypatch.setattr(ci, "curl", fake)
    monkeypatch.setattr("core.auth_harness.curl", fake)

    config = _config(time_based=False, require_identity=True)
    config["auth"] = {"identities": [{
        "name": "admin",
        "bearer_token": "lab-token",
        "verify_url": "http://lab.test/me",
        "success_marker": "admin",
    }]}

    result = asyncio.run(CommandInjectionScan(state, config).run())

    assert result == "done"
    findings = state.findings["findings"]
    assert len(findings) == 1
    assert findings[0]["verification"]["identity"] == "admin"
    protected_calls = [c for c in fake.calls
                       if urlparse(c["url"]).path == "/admin/diag"]
    assert protected_calls
    assert all(c["identity"] == "admin" for c in protected_calls)
    assert all(c["headers"].get("Authorization") == "Bearer lab-token"
               for c in protected_calls)


def test_unreachable_baseline_does_not_file(monkeypatch):
    state = _state()
    _add_get_point(state)

    async def fake(url, **kwargs):
        return {"status": 0, "body": "", "error": "deadline_exceeded"}

    monkeypatch.setattr(ci, "curl", fake)

    result = asyncio.run(
        CommandInjectionScan(state, _config(time_based=False)).run())

    assert result == "done"
    assert state.findings["findings"] == []


def test_disabled_and_require_identity_skip(monkeypatch):
    state = _state()
    _add_get_point(state)
    assert asyncio.run(
        CommandInjectionScan(state, _config(enabled=False)).run()) == "skipped"
    assert any(s["module_id"] == "command_injection_scan"
               for s in state.module["skipped"])

    state2 = _state()
    _add_get_point(state2)
    assert asyncio.run(
        CommandInjectionScan(
            state2, _config(require_identity=True, time_based=False)).run()
    ) == "skipped"
    assert state2.findings["findings"] == []
