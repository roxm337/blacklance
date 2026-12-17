"""Availability guards: missing binaries must never look like a clean result."""
import asyncio
import tempfile
from pathlib import Path

from state.manager import StateManager


def _state():
    tmpdir = Path(tempfile.mkdtemp())
    return StateManager(str(tmpdir / "run" / "example.com"))


def _config(domain="example.com"):
    return {"target": {"domain": domain},
            "paths": {"output_dir": str(Path(tempfile.mkdtemp()))}}


def test_wrappers_missing_curl_guards(monkeypatch):
    import tools.wrappers as wrappers

    monkeypatch.setattr(wrappers, "_missing", lambda tool: True)
    assert asyncio.run(wrappers.rdap_lookup("example.com"))["error"] == "missing: curl"
    assert asyncio.run(wrappers.crtsh("example.com")) == []
    assert asyncio.run(wrappers.otx_passive_dns("example.com")) == []
    assert asyncio.run(wrappers.hackertarget_hostsearch("example.com")) == []
    assert asyncio.run(wrappers.wayback_cdx("example.com")) == []
    assert asyncio.run(wrappers.asn_lookup("1.2.3.4"))["error"] == "missing: curl"


def test_asn_lookup_reports_missing_whois_fallback(monkeypatch):
    import tools.wrappers as wrappers

    monkeypatch.setattr(wrappers, "_missing", lambda tool: tool == "whois")

    async def fake_bash(command, timeout=120):
        return {"stdout": "not-json", "stderr": "", "exit_code": 0, "error": None}

    monkeypatch.setattr(wrappers, "bash", fake_bash)
    result = asyncio.run(wrappers.asn_lookup("1.2.3.4"))
    assert result["error"] == "missing: whois"
    assert result["asn"] == ""


def test_exploit_lookup_curl_guard(monkeypatch):
    import modules.exploit_lookup as exploit

    monkeypatch.setattr(exploit, "tool_available", lambda name: False)

    async def must_not_run(*args, **kwargs):
        raise AssertionError("bash must not run without curl")

    monkeypatch.setattr(exploit, "bash", must_not_run)
    assert asyncio.run(exploit._fetch_kev()) == {}
    assert asyncio.run(exploit.nvd_cve_lookup("CVE-2021-44228")) == {}
    assert asyncio.run(exploit.nvd_cve_search("apache")) == []


def test_origin_tls_probe_skips_without_openssl(monkeypatch):
    import modules.origin_discovery as origin

    monkeypatch.setattr(origin, "_missing", lambda tool: True)

    async def must_not_run(*args, **kwargs):
        raise AssertionError("openssl probe must not launch")

    monkeypatch.setattr(origin, "run_command", must_not_run)
    module = origin.OriginDiscovery(_state(), _config())
    assert asyncio.run(module._tls_probe("1.2.3.4")) == (0, "", [])


def test_tls_audit_skips_without_openssl(monkeypatch):
    import modules.tls_audit as tls

    monkeypatch.setattr(tls, "_missing", lambda tool: True)
    monkeypatch.setattr(tls, "curl", None)

    async def fake_cert(host, port=443):
        return {"san": [], "error": "missing: openssl"}

    async def fake_protocols(host, port=443):
        return {"error": "missing: openssl"}

    async def must_not_run(*args, **kwargs):
        raise AssertionError("openssl command must not launch")

    monkeypatch.setattr(tls, "cert_info", fake_cert)
    monkeypatch.setattr(tls, "tls_protocols", fake_protocols)
    monkeypatch.setattr(tls, "run_command", must_not_run)
    state = _state()
    module = tls.TLSAudit(state, _config())
    asyncio.run(module._audit_endpoint("example.com", 443))
    assert state.findings["findings"] == []
    assert asyncio.run(module._negotiated_weak_cipher("example.com", 443)) == ""


def test_port_scan_skips_without_naabu_or_nmap(monkeypatch):
    import modules.port_scan_module as port

    state = _state()
    state.add_asset("ip", "ip:203.0.113.9", "203.0.113.9",
                    confidence="CONFIRMED", sources=["test"], attrs={})
    monkeypatch.setattr(port, "tool_available", lambda name: False)
    assert asyncio.run(port.PortScan(state, _config()).run()) == "skipped"
    assert state.findings["findings"] == []
