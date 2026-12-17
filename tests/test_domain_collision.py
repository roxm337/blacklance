"""Domain-collision guards: localhost is a host, not a domain."""
import asyncio
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, patch

from state.manager import StateManager


def _state():
    tmpdir = Path(tempfile.mkdtemp())
    return StateManager(str(tmpdir / "run" / "example.com"))


def _config(domain="example.com", base_url=""):
    target = {"domain": domain}
    if base_url:
        target["base_url"] = base_url
    return {"target": target,
            "paths": {"output_dir": str(Path(tempfile.mkdtemp()))}}


def test_loopback_default_port_url_is_not_the_lab_target():
    from core.probe_targets import in_scope_url

    base = "http://localhost:3000"
    assert in_scope_url("http://localhost:3000/rest/products", base, "localhost")
    assert in_scope_url("http://localhost:8094/api/v1/status", base, "localhost")
    assert not in_scope_url("http://localhost/old/page.php", base, "localhost")
    assert not in_scope_url("https://localhost/old/page.php", base, "localhost")
    assert not in_scope_url("https://www.youtube.com/watch?v=1", base, "localhost")


def test_wayback_drops_unrelated_and_bare_localhost_archives(monkeypatch):
    import modules.wayback as wayback_module
    from modules.wayback import WaybackMachine
    from core.site_profile import clear_profiles

    clear_profiles()
    target_url = "http://localhost:3000/old?api_key=AKIA4Q7X9K2M5P8R3T6V1"
    bare_url = "http://localhost/old?api_key=AKIA4Q7X9K2M5P8R3T6V1"
    external_url = "https://www.youtube.com/watch?v=1"

    async def fake_cdx(domain, limit=5000):
        return [{"original": target_url, "timestamp": "20200101"},
                {"original": bare_url, "timestamp": "20200101"},
                {"original": external_url, "timestamp": "20200101"}]

    async def fake_gau(domain, timeout=90):
        return []

    async def fake_fetch(url, timeout=10):
        if url == "http://localhost:3000":
            return {"status": 200, "body": "BASE SHELL", "time_ms": 5, "url": url}
        return {"status": 200, "body": "live secret AKIAZZZZZZZZZZZZZZZZ",
                "time_ms": 5, "url": url}

    monkeypatch.setattr(wayback_module, "wayback_cdx", fake_cdx)
    monkeypatch.setattr(wayback_module, "gau_urls", fake_gau)
    monkeypatch.setattr(wayback_module, "curl_with_status", fake_fetch)
    state = _state()
    result = asyncio.run(WaybackMachine(
        state, _config("localhost", "http://localhost:3000")).run())

    assert result == "done"
    attrs = state.get_assets_by_type("wayback_data")[0]["attrs"]
    assert attrs["total_urls"] == 1
    for finding in state.findings["findings"]:
        joined = " ".join(finding.get("evidence") or [])
        assert external_url not in joined
        assert bare_url not in joined


def test_wayback_skips_when_only_out_of_scope_archives(monkeypatch):
    import modules.wayback as wayback_module
    from modules.wayback import WaybackMachine

    async def fake_cdx(domain, limit=5000):
        return [{"original": "https://www.youtube.com/watch?v=1",
                 "timestamp": "20200101"}]

    async def fake_gau(domain, timeout=90):
        return []

    monkeypatch.setattr(wayback_module, "wayback_cdx", fake_cdx)
    monkeypatch.setattr(wayback_module, "gau_urls", fake_gau)
    state = _state()
    result = asyncio.run(WaybackMachine(state, _config("example.com")).run())
    assert result == "skipped"
    assert state.findings["findings"] == []


def test_deep_crawl_drops_external_urls():
    from modules.deep_crawl import DeepCrawl

    state = _state()
    module = DeepCrawl(state, _config("x.test", "https://x.test"))
    module.target = "https://x.test"

    async def fake_crawl(target, depth=2, timeout=180):
        return ["https://x.test/api/v1/users",
                "https://rpc.thirdparty.example/v1",
                "https://www.youtube.com/embed/abc"]

    with patch("modules.deep_crawl.tool_available",
               side_effect=lambda name: name == "katana"), \
         patch("modules.deep_crawl.katana_crawl", new=AsyncMock(
             side_effect=fake_crawl)), \
         patch("modules.deep_crawl.hakrawler_crawl", new=AsyncMock()):
        result = asyncio.run(module.run())
    assert result == "done"
    values = {a["value"] for t in ("url", "api_endpoint")
              for a in state.get_assets_by_type(t)}
    assert values == {"https://x.test/api/v1/users"}
    assert "rpc.thirdparty.example" not in str(values)


def test_email_security_skips_localhost():
    from modules.email_security_module import EmailSecurity

    state = _state()
    result = asyncio.run(EmailSecurity(
        state, _config("localhost", "http://localhost:3000")).run())
    assert result == "skipped"
    assert state.findings["findings"] == []


def test_cloud_enum_does_not_permute_localhost():
    from modules.cloud_enum import CloudEnum

    state = _state()
    config = _config("localhost", "http://localhost:3000")
    config["wordlists"] = {"bucket_prefixes": ["test", "dev"],
                           "bucket_suffixes": ["", "-backup"]}
    assert CloudEnum(state, config)._generate_candidates() == []
