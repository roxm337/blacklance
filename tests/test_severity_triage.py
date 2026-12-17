"""Phase 4c scanner-laundered severity regressions.

Unconfirmed scanner output must not keep the tool's HIGH/CRITICAL claim.
"""

import asyncio
import tempfile
from pathlib import Path
from unittest.mock import patch

import modules.xss_scan as xmod
from modules.nuclei_scan import NucleiScan
from modules.xss_scan import XSSScan
from state.manager import StateManager


def _state():
    return StateManager(str(Path(tempfile.mkdtemp()) / "example.test"))


def _config(module="xss_scan", extra=None):
    return {"target": {"domain": "example.test",
                       "base_url": "https://example.test"},
            "modules": {module: dict(extra or {})}, "paths": {}, "auth": {}}


def test_dalfox_candidate_is_medium_not_high():
    state = _state()
    module = XSSScan(state, _config())

    async def fake_dalfox(urls, **kwargs):
        return {"available": True, "exit_code": 0, "results": [{
            "url": "https://example.test/?q=1",
            "payload": "<svg onload=alert(1)>",
            "evidence": "dalfox saw a reflected payload",
        }]}

    async def no_headers(self, pages, browser):
        return []

    async def no_browser():
        return False

    with patch.object(xmod, "tool_available", lambda name: True), \
         patch.object(xmod, "dalfox_scan", new=fake_dalfox), \
         patch.object(XSSScan, "_test_header_reflection", new=no_headers), \
         patch.object(xmod, "_playwright_available", new=no_browser):
        asyncio.run(module.run())

    findings = [f for f in state.findings["findings"]
                if f["title"] == "Dalfox XSS Candidate"]
    assert findings
    assert findings[0]["severity"] == "MEDIUM"
    assert findings[0]["verified"] is False


def test_nuclei_unconfirmed_is_medium_and_confirmed_keeps_template_severity():
    match = {"template_id": "t1", "matched_at": "https://example.test/",
             "severity": "HIGH", "name": "Exposed Panel", "type": "http"}

    async def no_reval(self, item, rate_limit):
        return False, "did not re-fire"

    async def yes_reval(self, item, rate_limit):
        return True, "matched again"

    state = _state()
    module = NucleiScan(state, _config("nuclei_scan"))
    with patch.object(NucleiScan, "_revalidate_match", new=no_reval):
        asyncio.run(module._record_matches(
            [match], {}, "https://example.test", [], set(), 0))
    finding = state.findings["findings"][0]
    assert finding["severity"] == "MEDIUM"
    assert finding["confidence"] == "FIRM"
    assert finding["verified"] is False
    assert "candidate" in finding["title"]

    state2 = _state()
    module2 = NucleiScan(state2, _config("nuclei_scan"))
    with patch.object(NucleiScan, "_revalidate_match", new=yes_reval):
        asyncio.run(module2._record_matches(
            [match], {}, "https://example.test", [], set(), 0))
    finding2 = state2.findings["findings"][0]
    assert finding2["severity"] == "HIGH"
    assert finding2["confidence"] == "CONFIRMED"
    assert finding2["verified"] is True
    assert "candidate" not in finding2["title"]
