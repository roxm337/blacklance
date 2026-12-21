"""Stage module: deserialization sink detection and pickle timing proof.

The module must find serialized values already on the surface, fingerprint
suspicious parameters with benign/corrupted values, and escalate a confirmed
Python pickle sink to the shared sleep oracle. Generic 500s stay negative.
"""

import asyncio
import base64
import json
import pickle
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from actions.web import deserialization as de
from modules import deserialization_scan as ds
from modules.deserialization_scan import DeserializationScan
from state.manager import StateManager


PHP = 'a:1:{s:4:"name";s:3:"bob";}'
PICKLE = base64.b64encode(
    pickle.dumps({"probe": "bhs"}, protocol=4)).decode()


def _state():
    tmpdir = Path(tempfile.mkdtemp())
    return StateManager(str(tmpdir / "run" / "lab.test"))


def _config(**module_cfg):
    return {
        "target": {"domain": "lab.test", "base_url": "http://lab.test"},
        "auth": {},
        "modules": {"deserialization_scan": module_cfg},
        "paths": {},
        "waf": {"block_codes": [429, 503]},
    }


def _value_from_request(url, data):
    parsed = urlparse(url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    if "data" in query:
        return query["data"][0]
    if data:
        try:
            payload = json.loads(data)
        except (TypeError, ValueError):
            payload = {}
        if isinstance(payload, dict) and "data" in payload:
            return str(payload["data"])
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
        result = self.handler(url, method, value, headers or {})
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


def _add_url(state, url):
    state.add_asset("url", f"url:{url}", url,
                    confidence="FIRM", sources=["test"], attrs={})


def _pickle_handler(url, method, value, headers):
    if urlparse(url).path == "/me":
        return {"status": 200, "body": '{"user":"admin"}', "url": url}
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:
        return "ok"
    if b"sleep 0.05" in raw:
        return 0.08, "ok"
    if raw.startswith((b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")):
        try:
            pickle.loads(raw)
        except Exception as exc:
            return f"pickle.UnpicklingError: {exc}"
    return "ok"


def test_discovered_pickle_sink_escalates_to_rce(monkeypatch):
    state = _state()
    url = f"http://lab.test/load?data={PICKLE}"
    _add_url(state, url)
    fake = _FakeHTTP(_pickle_handler)
    monkeypatch.setattr(ds, "curl", fake)

    result = asyncio.run(DeserializationScan(state, _config(
        pickle_rce=True, sleep_seconds=0.05, fingerprint_params=False)).run())

    assert result == "done"
    findings = state.findings["findings"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["verified"] is True
    assert finding["confidence"] == "CONFIRMED"
    assert finding["severity"] == "CRITICAL"
    assert finding["category"] == "Insecure Deserialization"
    assert finding["cwe"] == ["CWE-502"]
    assert finding["title"] == "Python Pickle Code Execution: data"
    assert finding["verification"]["method"] == "pickle_timing_differential"
    assert finding["verification"]["deserialization_detected"] is True


def test_discovered_php_value_detected_by_parser_error(monkeypatch):
    state = _state()
    url = f"http://lab.test/profile?data={PHP}"
    _add_url(state, url)

    def handler(url, method, value, headers):
        if value == PHP:
            return "profile updated"
        return "Warning: unserialize(): Error at offset 4 of 24 bytes"

    fake = _FakeHTTP(handler)
    monkeypatch.setattr(ds, "curl", fake)

    result = asyncio.run(DeserializationScan(state, _config(
        pickle_rce=False, fingerprint_params=False)).run())

    assert result == "done"
    findings = state.findings["findings"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["severity"] == "HIGH"
    assert finding["verified"] is True
    assert finding["title"] == "Insecure Deserialization (php): data"
    assert finding["verification"]["method"] == "deserialization_parser_error"
    assert finding["verification"]["deserializer_error"].startswith(
        "unserialize")


def test_suspicious_json_body_param_is_fingerprinted_and_escalated(
        monkeypatch):
    state = _state()
    url = "http://lab.test/api/load"
    state.add_asset(
        "api_endpoint", f"api_endpoint:{url}", url,
        confidence="FIRM", sources=["test"],
        attrs={"methods": ["POST"], "params": ["body:data"]})
    fake = _FakeHTTP(_pickle_handler)
    monkeypatch.setattr(ds, "curl", fake)

    result = asyncio.run(DeserializationScan(state, _config(
        pickle_rce=True, sleep_seconds=0.05,
        fingerprint_params=True)).run())

    assert result == "done"
    findings = state.findings["findings"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["severity"] == "CRITICAL"
    assert finding["verification"]["location"] == "body"
    assert finding["verification"]["method_http"] == "POST"
    assert finding["title"] == "Python Pickle Code Execution: data"
    assert any(c["method"] == "POST" and c["data"] for c in fake.calls)


def test_generic_500_and_echo_do_not_prove(monkeypatch):
    state = _state()
    _add_url(state, f"http://lab.test/load?data={PICKLE}")

    def handler(url, method, value, headers):
        if urlparse(url).path == "/me":
            return {"status": 200, "body": '{"user":"admin"}', "url": url}
        return "Internal Server Error: something broke"

    fake = _FakeHTTP(handler)
    monkeypatch.setattr(ds, "curl", fake)

    result = asyncio.run(DeserializationScan(state, _config(
        pickle_rce=True, sleep_seconds=0.05, fingerprint_params=False)).run())

    assert result == "done"
    assert state.findings["findings"] == []


def test_verified_identity_is_used_for_protected_candidate(monkeypatch):
    state = _state()
    url = f"http://lab.test/admin/load?data={PHP}"
    _add_url(state, url)

    def handler(url, method, value, headers):
        if urlparse(url).path == "/me":
            return {"status": 200, "body": '{"user":"admin"}', "url": url}
        if headers.get("Authorization") != "Bearer lab-token":
            return {"status": 401, "body": "unauthorized", "url": url}
        if value == PHP:
            return {"status": 200, "body": "ok", "url": url}
        return {"status": 500,
                "body": "unserialize(): Error at offset 4 of 24 bytes",
                "url": url}

    fake = _FakeHTTP(handler)
    monkeypatch.setattr(ds, "curl", fake)
    monkeypatch.setattr("core.auth_harness.curl", fake)

    config = _config(pickle_rce=False, fingerprint_params=False,
                     require_identity=True)
    config["auth"] = {"identities": [{
        "name": "admin",
        "bearer_token": "lab-token",
        "verify_url": "http://lab.test/me",
        "success_marker": "admin",
    }]}

    result = asyncio.run(DeserializationScan(state, config).run())

    assert result == "done"
    findings = state.findings["findings"]
    assert len(findings) == 1
    assert findings[0]["verification"]["identity"] == "admin"
    protected = [c for c in fake.calls
                 if urlparse(c["url"]).path == "/admin/load"]
    assert protected
    assert all(c["identity"] == "admin" for c in protected)
    assert all(c["headers"].get("Authorization") == "Bearer lab-token"
               for c in protected)


def test_disabled_and_empty_surface_skip(monkeypatch):
    state = _state()
    assert asyncio.run(
        DeserializationScan(state, _config(enabled=False)).run()) == "skipped"
    assert any(s["module_id"] == "deserialization_scan"
               for s in state.module["skipped"])

    state2 = _state()
    assert asyncio.run(
        DeserializationScan(state2, _config()).run()) == "skipped"
    assert state2.findings["findings"] == []


def test_base64_tamper_stays_base64_for_binary_formats():
    tampered = dict(de._tampers(PICKLE, "python"))
    assert "bad-opcode" in tampered
    raw = base64.b64decode(tampered["bad-opcode"], validate=True)
    assert raw.startswith((b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05"))
    java = base64.b64encode(b"\xac\xed\x00\x05\x74\x00\x03bhs").decode()
    corrupt = dict(de._tampers(java, "java"))["corrupt-stream"]
    assert base64.b64decode(corrupt, validate=True).startswith(b"\xac\xed\x00")
