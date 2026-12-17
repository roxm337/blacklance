"""WCVS integration: candidate parsing, bounded invocation, native re-proof.

WCVS is a candidate generator. Its hits must never reach a finding on their
own; only the module's own marker-and-cacheable oracle can confirm one.
"""

import asyncio
import json
import tempfile
from pathlib import Path

import modules.cache_audit as ca
from modules.cache_audit import CacheAudit, candidate_vectors
from state.manager import StateManager
from tools import external
from tools.external import parse_wcvs_report, wcvs_scan


SAMPLE_REPORT = {
    "name": "Web_Cache_Vulnerability_Scanner",
    "foundVulnerabilities": True,
    "websites": [
        {
            "url": "https://acme.test",
            "isVulnerable": True,
            "hasError": False,
            "results": [
                {
                    "technique": "Headers",
                    "isVulnerable": True,
                    "checks": [
                        {
                            "identifier": "header X-Forwarded-Host",
                            "reason": "reflected in body",
                            "reflections": ["X-Forwarded-Host: p123"],
                        }
                    ],
                },
                {
                    "technique": "Parameters",
                    "isVulnerable": True,
                    "checks": [
                        {"identifier": "parameter q", "reason": "changed status"}
                    ],
                },
                {
                    "technique": "Headers",
                    "isVulnerable": False,
                    "checks": [{"identifier": "header X-Ignored"}],
                },
                {
                    "technique": "CSS poisoning",
                    "isVulnerable": True,
                    "checks": [],
                },
            ],
        }
    ],
}


def test_parse_wcvs_report_flattens_only_vulnerable_results():
    candidates = parse_wcvs_report(SAMPLE_REPORT)

    assert [c["technique"] for c in candidates] == [
        "Headers", "Parameters", "CSS poisoning"]
    assert candidates[0]["identifier"] == "header X-Forwarded-Host"
    assert candidates[0]["url"] == "https://acme.test"
    assert candidates[0]["reflections"] == ["X-Forwarded-Host: p123"]
    # Non-vulnerable result is dropped.
    assert all("X-Ignored" not in c["identifier"] for c in candidates)


def test_parse_wcvs_report_tolerates_garbage():
    assert parse_wcvs_report(None) == []
    assert parse_wcvs_report({}) == []
    assert parse_wcvs_report({"websites": [None, {"url": "u"}]}) == []


def test_candidate_vectors_maps_report_identifiers():
    assert candidate_vectors("Headers", "header X-Forwarded-Host") == [
        ("header", "X-Forwarded-Host")]
    assert candidate_vectors(
        "Forward/Host Headers",
        "X-Forwarded-Host and X-Forwarded-Scheme") == [
        ("header", "X-Forwarded-Host"), ("header", "X-Forwarded-Scheme")]
    assert candidate_vectors("Parameters", "parameter q") == [
        ("parameter", "q")]
    # Techniques our oracle cannot reproduce stay unproven.
    assert candidate_vectors("CSS poisoning", "n/a") == []
    assert candidate_vectors("Headers", "header X response splitting") == []
    assert candidate_vectors("Parameters", "parameter https://evil") == []


def test_wcvs_missing_tool_returns_missing(monkeypatch):
    monkeypatch.setattr(external, "tool_available", lambda name: False)
    result = asyncio.run(wcvs_scan("https://acme.test"))
    assert result == {"available": False, "results": [], "error": "missing"}


def test_wcvs_scan_bounded_args_and_reads_new_report(monkeypatch, tmp_path):
    out_dir = tmp_path / "reports"
    calls = []

    async def fake_run(args, timeout=120, stdin_data=""):
        calls.append(args)
        assert args[0] == "wcvs"
        assert args[1:3] == ["-u", "https://acme.test"]
        assert "-gr" in args and "-gp" in args
        assert args[args.index("-rr") + 1] == "2"
        assert "--nostatusline" in args
        assert "--skiptimebased" in args
        assert args[args.index("--recursivity") + 1] == "0"
        buster = args[args.index("-cb") + 1]
        assert buster.startswith("osintcb")
        (out_dir / "WCVS_2026-01-01_00-00-00_abcd1234_Report.json").write_text(
            json.dumps(SAMPLE_REPORT), encoding="utf-8")
        return {"stdout": "", "stderr": "", "exit_code": 0, "error": None}

    monkeypatch.setattr(external, "tool_available", lambda name: True)
    monkeypatch.setattr(external, "run_command", fake_run)

    result = asyncio.run(wcvs_scan("https://acme.test", output_dir=str(out_dir)))

    assert len(calls) == 1
    assert result["available"] is True
    assert result["report_found"] is True
    assert result["report_file"].endswith("_Report.json")
    assert len(result["results"]) == 3


# ── module integration ───────────────────────────────────────────

def _state():
    st = StateManager(str(Path(tempfile.mkdtemp()) / "acme.test"))
    st.add_asset("webapp", "webapp:https://acme.test", "https://acme.test",
                 confidence="CONFIRMED", sources=["t"], attrs={})
    return st


def _fake_curl(header_that_reflects=""):
    async def fake_curl(url, output="status", headers=None, timeout=12, **kw):
        hdr = ("HTTP/1.1 200 OK\nX-Cache: HIT\n"
               "Cache-Control: public, max-age=60\n")
        name, marker = "", ""
        if headers:
            for k, v in headers.items():
                name, val = k, str(v)
                if val.startswith("wcp"):
                    marker = val
        if name == header_that_reflects and marker:
            return {"status": 200, "headers": hdr,
                    "body": f"<html>{marker}</html>"}
        return {"status": 200, "headers": hdr, "body": "<html>home</html>"}
    return fake_curl


async def _fake_cws(url, **kw):
    return {"status": 404, "body": "", "content_type": ""}


def _module(st):
    m = CacheAudit(st, {"target": {"domain": "acme.test", "active": False},
                        "modules": {"cache_audit": {"wcvs_max_targets": 1}},
                        "paths": {}})
    m.domain = "acme.test"
    return m


def test_wcvs_candidate_reproven_by_native_oracle_files_finding(monkeypatch):
    st = _state()

    async def fake_wcvs(url, timeout=300, **kw):
        return {
            "available": True,
            "results": [{"url": url, "technique": "Headers",
                         "identifier": "header X-Custom-Header",
                         "reason": "reflected", "reflections": []}],
            "report_file": "", "report_found": False,
            "exit_code": 0, "error": None,
        }

    monkeypatch.setattr(ca, "curl", _fake_curl("X-Custom-Header"))
    monkeypatch.setattr(ca, "curl_with_status", _fake_cws)
    monkeypatch.setattr(ca, "tool_available", lambda name: name == "wcvs")
    monkeypatch.setattr(ca, "wcvs_scan", fake_wcvs)

    assert asyncio.run(_module(st).run()) == "done"
    titles = [f["title"] for f in st.findings["findings"]]
    assert titles == ["Web cache poisoning via unkeyed header"]
    finding = st.findings["findings"][0]
    assert finding["verification"]["source"] == "wcvs_reproved"
    assert finding["verification"]["header"] == "X-Custom-Header"


def test_unproven_wcvs_candidate_never_becomes_a_finding(monkeypatch):
    st = _state()

    async def fake_wcvs(url, timeout=300, **kw):
        return {
            "available": True,
            "results": [{"url": url, "technique": "Headers",
                         "identifier": "header X-Never-Reflected",
                         "reason": "candidate", "reflections": []}],
            "report_file": "", "report_found": False,
            "exit_code": 0, "error": None,
        }

    # No header reflects the marker, so our oracle cannot confirm the hit.
    monkeypatch.setattr(ca, "curl", _fake_curl(""))
    monkeypatch.setattr(ca, "curl_with_status", _fake_cws)
    monkeypatch.setattr(ca, "tool_available", lambda name: name == "wcvs")
    monkeypatch.setattr(ca, "wcvs_scan", fake_wcvs)

    assert asyncio.run(_module(st).run()) == "done"
    assert st.findings["findings"] == []


def test_wcvs_can_be_switched_off_in_config(monkeypatch):
    st = _state()
    called = []

    async def fake_wcvs(url, timeout=300, **kw):
        called.append(url)
        return {"available": True, "results": []}

    monkeypatch.setattr(ca, "curl", _fake_curl(""))
    monkeypatch.setattr(ca, "curl_with_status", _fake_cws)
    monkeypatch.setattr(ca, "tool_available", lambda name: True)
    monkeypatch.setattr(ca, "wcvs_scan", fake_wcvs)

    m = CacheAudit(st, {"target": {"domain": "acme.test"},
                        "modules": {"cache_audit": {"wcvs": False}},
                        "paths": {}})
    m.domain = "acme.test"
    asyncio.run(m.run())
    assert called == []
