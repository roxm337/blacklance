"""Phase 7 residual triage regressions: cloud_enum breadth/429, scope filter."""

import asyncio
import json
from pathlib import Path

import modules.cloud_enum as cloud_module
import modules.dns_takeover as dns_module
from modules.cloud_enum import CloudEnum
from modules.dns_takeover import DNSTakeover
from state.manager import StateManager


def _state(tmp_path):
    return StateManager(str(tmp_path / "run" / "acme.test"))


def test_cloud_enum_honours_full_prefix_suffix_lists_and_caps(tmp_path):
    state = _state(tmp_path)
    prefixes = [f"p{i}" for i in range(12)]
    suffixes = [f"s{i}" for i in range(12)]
    config = {"target": {"domain": "acme.com"},
              "wordlists": {"bucket_prefixes": prefixes,
                            "bucket_suffixes": suffixes},
              "modules": {"cloud_enum": {"max_candidates": 10000}}}
    candidates = CloudEnum(state, config)._generate_candidates()
    assert "p11acmes11" in candidates, "old 8x8 slice dropped late entries"

    config["modules"]["cloud_enum"]["max_candidates"] = 5
    capped = CloudEnum(state, config)._generate_candidates()
    assert len(capped) == 5, "candidate cap must still bound the sweep"


def test_cloud_enum_429_retries_once(monkeypatch, tmp_path):
    calls = []

    async def fake_curl(url, output="status", **kwargs):
        if output == "status":
            calls.append(url)
            if url == "https://bucket.s3.amazonaws.com" and calls.count(url) == 1:
                return {"status": 429, "body": ""}
            return {"status": 200, "body": ""}
        return {"status": 200, "body": "<ListBucketResult></ListBucketResult>"}

    async def no_sleep(_):
        return None

    monkeypatch.setattr(cloud_module, "curl", fake_curl)
    monkeypatch.setattr(cloud_module.asyncio, "sleep", no_sleep)
    module = CloudEnum(_state(tmp_path), {
        "target": {"domain": "acme.com"},
        "wordlists": {"bucket_prefixes": [""], "bucket_suffixes": [""]},
        "modules": {"cloud_enum": {"max_candidates": 1}}})
    module._generate_candidates = lambda: ["bucket"]
    assert asyncio.run(module.run()) == "done"
    assert calls.count("https://bucket.s3.amazonaws.com") == 2, \
        "429 must get exactly one bounded retry"


def test_dns_takeover_marks_fingerprint_fetch_failure(monkeypatch, tmp_path):
    async def fake_dig(record_type, host):
        if record_type == "CNAME":
            return {"answers": ["old.example.net."]}
        return {"answers": []}

    async def failing_curl(url, **kwargs):
        raise OSError("connection reset")

    monkeypatch.setattr(dns_module, "dig", fake_dig)
    monkeypatch.setattr(dns_module, "curl_with_status", failing_curl)
    monkeypatch.setattr(dns_module, "tool_available", lambda name: False)
    state = _state(tmp_path)
    state.add_asset("subdomain", "sub:www.acme.test", "www.acme.test",
                    confidence="FIRM", sources=["test"])
    config = {"target": {"domain": "acme.test"},
              "modules": {"dns_takeover": {"dnsreaper": False}},
              "paths": {}, "auth": {}}
    assert asyncio.run(DNSTakeover(state, config).run()) == "done"
    evidence = [item for item in state.evidence["items"]
                if item.get("type") == "dns"]
    payload = json.loads(
        (Path(state.output_dir) / evidence[-1]["path"]).read_text())["data"]
    assert payload["body_fetch_failed"] is True
