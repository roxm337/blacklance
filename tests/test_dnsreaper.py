"""I8 — dnsReaper candidate sweep and dns_takeover plug."""

import asyncio
import json
import tempfile
from pathlib import Path

import modules.dns_takeover as dns_module
from modules.dns_takeover import DNSTakeover
from state.manager import StateManager
from tools import external
from tools.external import dnsreaper_scan, parse_dnsreaper_report


SAMPLE = [{
    "domain": "old.example.test",
    "signature": "aws_s3",
    "info": "Bucket does not exist",
    "confidence": "CONFIRMED",
    "a_records": [],
    "aaaa_records": [],
    "cname_records": ["old.s3.amazonaws.com."],
    "ns_records": [],
    "more_info_url": "https://example.invalid/sig",
}]


def test_parse_dnsreaper_report_variants():
    assert parse_dnsreaper_report(json.dumps(SAMPLE))[0]["signature"] == "aws_s3"
    assert parse_dnsreaper_report(json.dumps(SAMPLE[0]))[0]["domain"] == "old.example.test"
    streamed = '[\n' + json.dumps(SAMPLE[0]) + '\n]'
    assert parse_dnsreaper_report(streamed)[0]["cname_records"] == [
        "old.s3.amazonaws.com."]
    assert parse_dnsreaper_report("") == []
    assert parse_dnsreaper_report("not json") == []
    assert parse_dnsreaper_report(None) == []


def test_dnsreaper_missing_tool(monkeypatch):
    monkeypatch.setattr(external, "tool_available", lambda name: False)
    result = asyncio.run(dnsreaper_scan(["a.example.test"]))
    assert result["available"] is False
    assert result["error"] == "missing"


def test_dnsreaper_scan_bounded_args_and_report(monkeypatch, tmp_path):
    out_dir = tmp_path / "reports"
    calls = []

    async def fake_run(args, timeout=120, stdin_data=""):
        calls.append(args)
        assert args[0] == "dnsreaper"
        assert args[1] == "file"
        input_path = Path(args[args.index("--filename") + 1])
        out_path = Path(args[args.index("--out") + 1])
        assert "a.example.test" in input_path.read_text()
        assert "b.example.test" in input_path.read_text()
        out_path.write_text(json.dumps(SAMPLE), encoding="utf-8")
        return {"stdout": "", "stderr": "", "exit_code": 0, "error": None}

    monkeypatch.setattr(external, "tool_available", lambda name: True)
    monkeypatch.setattr(external, "run_command", fake_run)

    result = asyncio.run(dnsreaper_scan(
        ["a.example.test", "b.example.test"], output_dir=str(out_dir),
        timeout=60, parallelism=4, disable_probable=True))

    args = calls[0]
    assert args[args.index("--out-format") + 1] == "json"
    assert args[args.index("--parallelism") + 1] == "4"
    assert "--disable-probable" in args
    assert "--nocolour" in args
    assert result["available"] is True
    assert result["results"][0]["domain"] == "old.example.test"
    assert result["report_file"].endswith(".json")


# ── module plug ─────────────────────────────────────────────────

def _state():
    st = StateManager(str(Path(tempfile.mkdtemp()) / "example.test"))
    for host in ("old.example.test", "cand.example.test"):
        st.add_asset("subdomain", f"sub:{host}", host,
                     confidence="FIRM", sources=["test"])
    return st


def _config():
    return {"target": {"domain": "example.test",
                       "base_url": "https://example.test"},
            "modules": {"dns_takeover": {"dnsreaper": True, "dnsreaper_timeout": 30}},
            "paths": {}, "auth": {}}


def test_dnsreaper_candidate_is_tentative_and_skips_native_confirmed(monkeypatch):
    state = _state()
    module = DNSTakeover(state, _config())

    async def fake_dig(record_type, host):
        if record_type == "CNAME":
            if host == "old.example.test":
                return {"answers": ["old-site.s3.amazonaws.com."]}
            return {"answers": ["cand.vendor.example."]}
        return {"answers": []}

    async def fake_curl(url, **kwargs):
        return {"status": 200, "body": ""}

    hits = [
        {"domain": "old.example.test", "signature": "aws_s3",
         "confidence": "CONFIRMED", "info": "NoSuchBucket"},
        {"domain": "cand.example.test", "signature": "any_provider",
         "confidence": "POTENTIAL", "info": "failed to resolve"},
    ]

    async def fake_dnsreaper(hosts, **kwargs):
        return {"available": True, "results": hits, "report_file": "r.json",
                "exit_code": 0, "error": None}

    monkeypatch.setattr(dns_module, "dig", fake_dig)
    monkeypatch.setattr(dns_module, "curl_with_status", fake_curl)
    monkeypatch.setattr(dns_module, "tool_available", lambda name: True)
    monkeypatch.setattr(dns_module, "dnsreaper_scan", fake_dnsreaper)

    assert asyncio.run(module.run()) == "done"
    findings = state.findings["findings"]
    native = [f for f in findings if f["title"].startswith("Subdomain Takeover")]
    candidates = [f for f in findings
                  if f["title"].startswith("DNS takeover candidate (dnsReaper)")]
    assert native, findings
    assert len(candidates) == 1
    candidate = candidates[0]
    assert candidate["confidence"] == "TENTATIVE"
    assert candidate["verified"] is False
    assert "not a proven dangling record" in candidate["description"]
    assert any("cand.example.test" in line for line in candidate["evidence"])
    assert any(item["type"] == "dnsreaper"
               for item in state.evidence["items"])


def test_dnsreaper_can_be_switched_off(monkeypatch):
    state = _state()
    config = _config()
    config["modules"]["dns_takeover"]["dnsreaper"] = False
    module = DNSTakeover(state, config)

    async def no_dig(record_type, host):
        return {"answers": []}

    async def boom(*args, **kwargs):
        raise AssertionError("dnsreaper must not be called when disabled")

    monkeypatch.setattr(dns_module, "dig", no_dig)
    monkeypatch.setattr(dns_module, "curl_with_status",
                        lambda *a, **k: None)
    monkeypatch.setattr(dns_module, "tool_available", lambda name: True)
    monkeypatch.setattr(dns_module, "dnsreaper_scan", boom)
    asyncio.run(module.run())
    assert not any(item["type"] == "dnsreaper"
                   for item in state.evidence["items"])
