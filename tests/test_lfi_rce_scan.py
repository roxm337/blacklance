"""Stage module: LFI escalation must prove PHP execution through the log."""

import asyncio
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from actions.web import rce as rce_action
from modules import lfi_rce_scan as lfi_rce
from modules.lfi_rce_scan import LFIRCEScan
from state.manager import StateManager


LOG = "/tmp/bhs-lfi-lab/access.log"


def _state():
    tmpdir = Path(tempfile.mkdtemp())
    return StateManager(str(tmpdir / "run" / "lab.test"))


def _config(**module_cfg):
    return {
        "target": {"domain": "lab.test", "base_url": "http://lab.test"},
        "auth": {},
        "modules": {"lfi_rce_scan": module_cfg},
        "paths": {},
        "waf": {"block_codes": [429, 503]},
    }


def _add_point(state, url="http://lab.test/view?file=about", param="file"):
    state.add_asset("parameter", f"parameter:{url}:{param}", param,
                    confidence="FIRM", sources=["test"],
                    attrs={"url": url, "method": "GET"})


class _FakeHTTP:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    async def __call__(self, url, method="GET", headers=None, data=None,
                       output="full", follow_redirects=False, timeout=15,
                       identity=None, **kwargs):
        self.calls.append({
            "url": url, "method": method, "headers": dict(headers or {}),
            "identity": identity,
        })
        value = parse_qs(urlparse(url).query).get("file", [""])[0]
        body = self.handler(url, value, headers or {})
        if isinstance(body, dict):
            body.setdefault("status", 200)
            body.setdefault("url", url)
            body.setdefault("body", "")
            return body
        return {"status": 200, "body": str(body), "url": url}


@pytest.fixture
def fixed_challenge(monkeypatch):
    monkeypatch.setattr(rce_action, "_challenge", lambda: (13, 17, 221))


def test_log_poisoning_executes_php_and_files_critical(
        monkeypatch, fixed_challenge):
    state = _state()
    _add_point(state)

    def handler(url, value, headers):
        if urlparse(url).path == "/me":
            return {"status": 200, "body": '{"user":"admin"}', "url": url}
        if "etc/passwd" in value:
            # macOS format, not root:x:0:0:
            return "root:*:0:0:System Administrator:/var/root:/bin/sh"
        if "access.log" in value:
            ua = str(headers.get("User-Agent") or "")
            return "221" if "<?php" in ua else "empty log"
        return "ok"

    fake = _FakeHTTP(handler)
    monkeypatch.setattr(lfi_rce, "curl", fake)

    result = asyncio.run(LFIRCEScan(state, _config(
        log_paths=[LOG])).run())

    assert result == "done"
    findings = state.findings["findings"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["verified"] is True
    assert finding["confidence"] == "CONFIRMED"
    assert finding["severity"] == "CRITICAL"
    assert finding["category"] == "Remote Code Execution"
    assert finding["cwe"] == ["CWE-94"]
    assert finding["verification"]["method"] == "lfi_log_poisoning_computed"
    assert finding["verification"]["log"] == LOG
    assert finding["verification"]["computed"] == 221
    poison = [c for c in fake.calls
              if "<?php" in str(c["headers"].get("User-Agent") or "")]
    assert poison


def test_raw_php_source_is_not_execution(monkeypatch, fixed_challenge):
    state = _state()
    _add_point(state)

    def handler(url, value, headers):
        if "etc/passwd" in value:
            return "root:x:0:0:root:/root:/bin/bash"
        if "access.log" in value:
            return "UA: <?php echo 13*17; ?> 221"
        return "ok"

    fake = _FakeHTTP(handler)
    monkeypatch.setattr(lfi_rce, "curl", fake)

    assert asyncio.run(LFIRCEScan(state, _config(log_paths=[LOG])).run()) == "done"
    assert state.findings["findings"] == []


def test_no_file_inclusion_never_escalates(monkeypatch, fixed_challenge):
    state = _state()
    _add_point(state)
    fake = _FakeHTTP(lambda url, value, headers: "<html>not found</html>")
    monkeypatch.setattr(lfi_rce, "curl", fake)

    assert asyncio.run(LFIRCEScan(state, _config(log_paths=[LOG])).run()) == "done"
    assert state.findings["findings"] == []


def test_verified_identity_is_used_for_protected_file_parameter(
        monkeypatch, fixed_challenge):
    state = _state()
    url = "http://lab.test/admin/view?file=about"
    _add_point(state, url=url)

    def handler(url, value, headers):
        if urlparse(url).path == "/me":
            return {"status": 200, "body": '{"user":"admin"}', "url": url}
        if headers.get("Authorization") != "Bearer lab-token":
            return {"status": 401, "body": "unauthorized", "url": url}
        if "etc/passwd" in value:
            return {"status": 200,
                    "body": "root:*:0:0:System Administrator:/var/root:/bin/sh",
                    "url": url}
        if "access.log" in value:
            ua = str(headers.get("User-Agent") or "")
            return {"status": 200, "body": "221" if "<?php" in ua else "",
                    "url": url}
        return {"status": 200, "body": "ok", "url": url}

    fake = _FakeHTTP(handler)
    monkeypatch.setattr(lfi_rce, "curl", fake)
    monkeypatch.setattr("core.auth_harness.curl", fake)

    config = _config(log_paths=[LOG], require_identity=True)
    config["auth"] = {"identities": [{
        "name": "admin",
        "bearer_token": "lab-token",
        "verify_url": "http://lab.test/me",
        "success_marker": "admin",
    }]}

    assert asyncio.run(LFIRCEScan(state, config).run()) == "done"
    findings = state.findings["findings"]
    assert len(findings) == 1
    assert findings[0]["verification"]["identity"] == "admin"
    protected = [c for c in fake.calls
                 if urlparse(c["url"]).path == "/admin/view"]
    assert protected
    assert all(c["identity"] == "admin" for c in protected)
    assert all(c["headers"].get("Authorization") == "Bearer lab-token"
               for c in protected)


def test_disabled_and_require_identity_skip(monkeypatch):
    state = _state()
    _add_point(state)
    assert asyncio.run(
        LFIRCEScan(state, _config(enabled=False)).run()) == "skipped"
    assert any(s["module_id"] == "lfi_rce_scan"
               for s in state.module["skipped"])

    state2 = _state()
    _add_point(state2)
    assert asyncio.run(
        LFIRCEScan(state2, _config(require_identity=True)).run()) == "skipped"
    assert state2.findings["findings"] == []
