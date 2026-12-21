"""Web cache poisoning probe."""

import asyncio
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import modules.cache_audit as ca
from modules.cache_audit import CacheAudit, cacheable_signals
from state.manager import StateManager


def test_cacheable_signals_detects_cdn_and_cache_control():
    assert "x-cache" in cacheable_signals("X-Cache: HIT\nServer: x")
    assert "cf-cache-status" in cacheable_signals("cf-cache-status: HIT")
    assert cacheable_signals("Server: nginx\nContent-Type: text/html") == []


def _state():
    st = StateManager(str(Path(tempfile.mkdtemp()) / "acme.com"))
    st.add_asset("webapp", "webapp:https://acme.com", "https://acme.com",
                 confidence="CONFIRMED", sources=["t"], attrs={})
    return st


def test_unkeyed_reflection_on_cacheable_response_is_high(monkeypatch):
    st = _state()

    async def fake_curl(url, output="status", headers=None, timeout=12, **kw):
        marker = ""
        if headers:
            for v in headers.values():
                if str(v).startswith("wcp"):
                    marker = v
        hdr = "HTTP/1.1 200 OK\nX-Cache: HIT\nCache-Control: public, max-age=60\n"
        body = f'<link href="https://{marker}/style.css">' if marker else "<html>home</html>"
        return {"status": 200, "headers": hdr, "body": body}

    async def fake_cws(url, **kw):
        return {"status": 404, "body": "", "content_type": ""}

    monkeypatch.setattr(ca, "curl", fake_curl)
    monkeypatch.setattr(ca, "curl_with_status", fake_cws)
    monkeypatch.setattr(ca, "tool_available", lambda name: False)

    m = CacheAudit(st, {"target": {"domain": "acme.com", "active": False},
                        "modules": {}, "paths": {}})
    m.domain = "acme.com"
    assert asyncio.run(m.run()) == "done"
    titles = [f["title"] for f in st.findings["findings"]]
    assert "Web cache poisoning via unkeyed header" in titles


def test_reflection_without_cacheability_is_not_reported(monkeypatch):
    st = _state()

    async def fake_curl(url, output="status", headers=None, timeout=12, **kw):
        # Reflects the header, but the response is NOT cacheable.
        marker = ""
        if headers:
            for v in headers.values():
                if str(v).startswith("wcp"):
                    marker = v
        return {"status": 200, "headers": "HTTP/1.1 200\nCache-Control: no-store\n",
                "body": f"https://{marker}/" if marker else "home"}

    async def fake_cws(url, **kw):
        return {"status": 404, "body": "", "content_type": ""}

    monkeypatch.setattr(ca, "curl", fake_curl)
    monkeypatch.setattr(ca, "curl_with_status", fake_cws)
    monkeypatch.setattr(ca, "tool_available", lambda name: False)

    m = CacheAudit(st, {"target": {"domain": "acme.com", "active": False},
                        "modules": {}, "paths": {}})
    m.domain = "acme.com"
    asyncio.run(m.run())
    assert st.findings["findings"] == []   # not cacheable → no finding


def _nextjs_state():
    st = _state()
    st.add_asset("tech_stack", "tech_stack:https://acme.com",
                 "https://acme.com", confidence="FIRM", sources=["t"],
                 attrs={"labels": ["Next.js"]})
    return st


def test_nextjs_internal_cache_poisoning_confirms_with_marker(monkeypatch):
    st = _nextjs_state()
    state = {"poisoned": False, "marker": ""}

    async def fake_curl(url, output="status", headers=None, timeout=12, **kw):
        headers = headers or {}
        if "__nextDataReq" in url and headers.get("x-now-route-matches"):
            state["poisoned"] = True
            marker = headers.get("User-Agent", "")
            state["marker"] = marker
            return {
                "status": 200,
                "headers": ("HTTP/1.1 200 OK\nContent-Type: application/json\n"
                            "Cache-Control: s-maxage=1, stale-while-revalidate\n"),
                "body": '{"pageProps":{"ua":"' + marker + '"}}',
            }
        if state["poisoned"]:
            return {
                "status": 200,
                "headers": ("HTTP/1.1 200 OK\nContent-Type: text/html\n"
                            "Cache-Control: s-maxage=1, stale-while-revalidate\n"),
                "body": '{"pageProps":{"ua":"' + state["marker"] + '"}}',
            }
        return {
            "status": 200,
            "headers": "HTTP/1.1 200 OK\nContent-Type: text/html\n"
                       "Cache-Control: private, no-store\n",
            "body": '<html><script id="__NEXT_DATA__"></script></html>',
        }

    async def fake_cws(url, **kw):
        return {"status": 404, "body": "", "content_type": ""}

    monkeypatch.setattr(ca, "curl", fake_curl)
    monkeypatch.setattr(ca, "curl_with_status", fake_cws)
    monkeypatch.setattr(ca, "tool_available", lambda name: False)

    m = CacheAudit(st, {"target": {"domain": "acme.com", "active": False},
                        "modules": {}, "paths": {}})
    m.domain = "acme.com"
    assert asyncio.run(m.run()) == "done"
    findings = [f for f in st.findings["findings"]
                if f["title"].startswith("Next.js internal cache poisoning")]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["verified"] is True
    assert finding["confidence"] == "CONFIRMED"
    assert finding["severity"] == "HIGH"
    assert finding["verification"]["method"] == "nextjs_internal_cache_poisoning"
    assert finding["verification"]["param"] == "__nextDataReq"


def test_nextjs_poison_without_normal_marker_is_not_finding(monkeypatch):
    st = _nextjs_state()

    async def fake_curl(url, output="status", headers=None, timeout=12, **kw):
        headers = headers or {}
        if "__nextDataReq" in url and headers.get("x-now-route-matches"):
            marker = headers.get("User-Agent", "")
            return {
                "status": 200,
                "headers": "HTTP/1.1 200 OK\nContent-Type: application/json\n"
                           "Cache-Control: s-maxage=1\n",
                "body": '{"pageProps":{"ua":"' + marker + '"}}',
            }
        return {
            "status": 200,
            "headers": "HTTP/1.1 200 OK\nContent-Type: text/html\n",
            "body": '<html><script id="__NEXT_DATA__"></script></html>',
        }

    async def fake_cws(url, **kw):
        return {"status": 404, "body": "", "content_type": ""}

    monkeypatch.setattr(ca, "curl", fake_curl)
    monkeypatch.setattr(ca, "curl_with_status", fake_cws)
    monkeypatch.setattr(ca, "tool_available", lambda name: False)
    m = CacheAudit(st, {"target": {"domain": "acme.com", "active": False},
                        "modules": {}, "paths": {}})
    m.domain = "acme.com"
    asyncio.run(m.run())
    assert not [f for f in st.findings["findings"]
                if f["title"].startswith("Next.js internal cache poisoning")]


def test_non_nextjs_target_skips_internal_cache_probe(monkeypatch):
    st = _state()
    calls = []

    async def fake_curl(url, output="status", headers=None, timeout=12, **kw):
        calls.append(url)
        return {"status": 200,
                "headers": "HTTP/1.1 200 OK\nContent-Type: text/html\n",
                "body": "<html><body>plain site</body></html>"}

    async def fake_cws(url, **kw):
        return {"status": 404, "body": "", "content_type": ""}

    monkeypatch.setattr(ca, "curl", fake_curl)
    monkeypatch.setattr(ca, "curl_with_status", fake_cws)
    monkeypatch.setattr(ca, "tool_available", lambda name: False)
    m = CacheAudit(st, {"target": {"domain": "acme.com", "active": False},
                        "modules": {}, "paths": {}})
    m.domain = "acme.com"
    asyncio.run(m.run())
    assert not any("__nextDataReq" in url for url in calls)
