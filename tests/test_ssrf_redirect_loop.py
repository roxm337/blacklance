"""SSRF redirect-loop oracle tests (no external network)."""

import asyncio
import http.client
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from core.redirect_loop import (
    RedirectLoopServer,
    loop_canary,
    loop_disclosure,
    make_loop_url,
)
from modules.ssrf_scan import SSRFScan
from state.manager import StateManager


def _state():
    state = StateManager(str(Path(tempfile.mkdtemp()) / "run" / "example.test"))
    url = "https://example.test/fetch?url=x"
    state.add_asset("parameter", f"param:{url}:url", "url",
                    confidence="FIRM", sources=["test"],
                    attrs={"url": url, "parameter": "url"})
    return state


def _config(**module_cfg):
    return {
        "target": {"domain": "example.test", "base_url": "https://example.test"},
        "auth": {},
        "modules": {"ssrf_scan": module_cfg},
        "paths": {},
        "waf": {"block_codes": [429, 503]},
    }


def test_loop_url_and_disclosure_helpers():
    url = make_loop_url("http://loop.test/", "tag123", hops=9)
    assert url == "http://loop.test/loop/tag123?n=0&hops=9"
    assert loop_disclosure(f"body {loop_canary('tag123')}", "tag123") == (
        "final body canary")
    chain = "HTTP/1.1 305 Use Proxy\nlocation: /loop/tag123?n=4"
    assert loop_disclosure(chain, "tag123") == "redirect chain"
    assert loop_disclosure("nothing", "tag123") == ""


def test_loop_server_increments_3xx_and_serves_canary():
    server = RedirectLoopServer("127.0.0.1", 0).start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=5)
        for n, expected in ((0, 302), (3, 305), (8, 310)):
            conn.request("GET", f"/loop/t?n={n}&hops=9")
            response = conn.getresponse()
            response.read()
            assert response.status == expected
            assert response.getheader("Location") == f"/loop/t?n={n + 1}&hops=9"
        conn.request("GET", "/loop/t?n=9&hops=9")
        response = conn.getresponse()
        body = response.read().decode()
        assert response.status == 200
        assert loop_canary("t") in body
        conn.close()
        assert len(server.hits) >= 4
    finally:
        server.stop()


def test_redirect_loop_disclosure_confirms_ssrf(monkeypatch):
    state = _state()
    calls = []

    async def fake_curl(url, **kwargs):
        calls.append(url)
        parsed = urlparse(url)
        value = parse_qs(parsed.query).get("url", [""])[0]
        if value.startswith("http://loop.test/loop/"):
            tag = value.split("/loop/", 1)[1].split("?", 1)[0]
            return {"status": 200, "body": loop_canary(tag)}
        return {"status": 200, "body": "ok"}

    import modules.ssrf_scan as ssrf_module
    monkeypatch.setattr(ssrf_module, "curl", fake_curl)
    module = SSRFScan(state, _config(
        redirect_loop=True, redirect_loop_base="http://loop.test"))
    module.oob = lambda: None
    assert asyncio.run(module.run()) == "done"
    findings = state.findings["findings"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["title"] == "SSRF response disclosure via HTTP redirect loop"
    assert finding["severity"] == "HIGH"
    assert finding["confidence"] == "CONFIRMED"
    assert finding["verified"] is True
    assert finding["verification"]["method"] == "ssrf_redirect_loop_disclosure"
    assert any("http://loop.test/loop/" in unquote(url) for url in calls)


def test_redirect_loop_silent_response_is_not_a_finding(monkeypatch):
    state = _state()

    async def fake_curl(url, **kwargs):
        return {"status": 200, "body": "ordinary response"}

    import modules.ssrf_scan as ssrf_module
    monkeypatch.setattr(ssrf_module, "curl", fake_curl)
    module = SSRFScan(state, _config(
        redirect_loop=True, redirect_loop_base="http://loop.test"))
    module.oob = lambda: None
    assert asyncio.run(module.run()) == "done"
    assert state.findings["findings"] == []


def test_redirect_chain_only_is_firm_candidate(monkeypatch):
    state = _state()

    async def fake_curl(url, **kwargs):
        parsed = urlparse(url)
        value = parse_qs(parsed.query).get("url", [""])[0]
        if value.startswith("http://loop.test/loop/"):
            tag = value.split("/loop/", 1)[1].split("?", 1)[0]
            return {"status": 500,
                    "body": f"HTTP/1.1 305 Use Proxy\\nlocation: /loop/{tag}?n=4"}
        return {"status": 200, "body": "ok"}

    import modules.ssrf_scan as ssrf_module
    monkeypatch.setattr(ssrf_module, "curl", fake_curl)
    module = SSRFScan(state, _config(
        redirect_loop=True, redirect_loop_base="http://loop.test"))
    module.oob = lambda: None
    assert asyncio.run(module.run()) == "done"
    finding = state.findings["findings"][0]
    assert finding["confidence"] == "FIRM"
    assert finding["verified"] is False
    assert finding["verification"]["method"] == "ssrf_redirect_loop_chain"
