"""smugglex integration: candidate parsing, bounded args, opsec gate.

smugglex widens the candidate surface (H2/h2c/TE) but never proves a
desync; core/http_smuggle.py stays the sole confirmed-finding source.
"""

import asyncio
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

from modules.http_smuggling import HTTPSmuggling, format_smugglex_candidate
from state.manager import StateManager
from tools import external
from tools.external import parse_smugglex_report, smugglex_scan


BATCH = {
    "smugglex_version": "0.4.0",
    "timestamp": "2026-01-01T00:00:00Z",
    "results": [
        {
            "target": "https://acme.test",
            "method": "POST",
            "timestamp": "2026-01-01T00:00:00Z",
            "checks": [
                {
                    "check_type": "H2.CL",
                    "vulnerable": True,
                    "payload_index": 2,
                    "normal_status": "HTTP/1.1 200 OK",
                    "attack_status": "HTTP/1.1 504 Gateway Timeout",
                    "normal_duration_ms": 12,
                    "attack_duration_ms": 3010,
                    "timestamp": "2026-01-01T00:00:00Z",
                    "confidence": "high",
                    "detection_signals": ["status_504", "timing_anomaly:3.5x"],
                    "payload": "POST / HTTP/1.1\r\n",
                },
                {"check_type": "TE.CL", "vulnerable": False,
                 "normal_duration_ms": 10, "timestamp": "x"},
            ],
        }
    ],
    "summary": {"total_targets": 1, "vulnerable_targets": 1,
                "total_checks": 2, "vulnerable_checks": 1},
}


def test_parse_smugglex_report_flattens_vulnerable_checks():
    hits = parse_smugglex_report(BATCH)
    assert len(hits) == 1
    hit = hits[0]
    assert hit["target"] == "https://acme.test"
    assert hit["check_type"] == "H2.CL"
    assert hit["confidence"] == "high"
    assert hit["detection_signals"] == ["status_504", "timing_anomaly:3.5x"]
    assert hit["attack_status"].startswith("HTTP/1.1 504")
    assert hit["payload_index"] == 2


def test_parse_smugglex_report_accepts_single_scan_and_stdout_json():
    single = {"target": "https://b.test", "checks": [
        {"check_type": "CL.TE", "vulnerable": True,
         "detection_signals": ["second_request_desync"]}]}
    assert parse_smugglex_report(single)[0]["check_type"] == "CL.TE"
    assert parse_smugglex_report(json.dumps(BATCH))[0]["check_type"] == "H2.CL"


def test_parse_smugglex_report_tolerates_garbage():
    assert parse_smugglex_report(None) == []
    assert parse_smugglex_report({}) == []
    assert parse_smugglex_report("not json") == []
    assert parse_smugglex_report({"results": [None, {"checks": "x"}]}) == []


def test_smugglex_scan_missing_tool(monkeypatch):
    monkeypatch.setattr(external, "tool_available", lambda name: False)
    result = asyncio.run(smugglex_scan("https://acme.test"))
    assert result == {"available": False, "results": [], "error": "missing"}


def test_smugglex_scan_builds_bounded_args_and_reads_report(
        monkeypatch, tmp_path):
    out_dir = tmp_path / "reports"
    calls = []

    async def fake_run(args, timeout=120, stdin_data=""):
        calls.append(args)
        out_path = args[args.index("-o") + 1]
        Path(out_path).write_text(json.dumps(BATCH), encoding="utf-8")
        return {"stdout": "", "stderr": "", "exit_code": 1, "error": None}

    monkeypatch.setattr(external, "tool_available", lambda name: True)
    monkeypatch.setattr(external, "run_command", fake_run)

    result = asyncio.run(smugglex_scan(
        "https://acme.test", output_dir=str(out_dir), timeout=60,
        requests_delay_ms=100, max_payloads=20, checks="h2-downgrade"))

    assert len(calls) == 1
    args = calls[0]
    assert args[0] == "smugglex"
    assert "--json" in args and "-q" in args
    assert args[args.index("-o") + 1].startswith(str(out_dir))
    assert args[args.index("-t") + 1] == "10"
    assert args[args.index("-j") + 1] == "1"
    assert args[args.index("-d") + 1] == "100"
    assert args[args.index("--max-payloads") + 1] == "20"
    assert args[args.index("-c") + 1] == "h2-downgrade"
    assert "-k" in args
    assert args[-1] == "https://acme.test"
    assert result["available"] is True
    assert result["exit_code"] == 1
    assert result["results"][0]["check_type"] == "H2.CL"
    assert result["report_file"].endswith(".json")


def test_smugglex_scan_falls_back_to_stdout_json(monkeypatch, tmp_path):
    async def fake_run(args, timeout=120, stdin_data=""):
        return {"stdout": json.dumps(BATCH), "stderr": "",
                "exit_code": 1, "error": None}

    monkeypatch.setattr(external, "tool_available", lambda name: True)
    monkeypatch.setattr(external, "run_command", fake_run)
    result = asyncio.run(smugglex_scan(
        "https://acme.test", output_dir=str(tmp_path / "r")))
    assert result["results"][0]["check_type"] == "H2.CL"


# ── module integration ───────────────────────────────────────────

def _config(module_cfg=None, opsec=None):
    cfg = {
        "target": {"domain": "example.test",
                   "base_url": "https://example.test"},
        "auth": {"identities": []},
        "waf": {"block_codes": [429, 503]},
        "modules": {"http_smuggling": dict(module_cfg or {})},
    }
    if opsec is not None:
        cfg["opsec"] = opsec
    return cfg


async def _always_ambiguous(self, target):
    return True, "test assumes ambiguity"


async def _never_oracle(self, target, mode="cl_te", variant="plain"):
    return False


def _hit(check_type="H2.CL"):
    return {"target": "https://example.test", "check_type": check_type,
            "confidence": "high",
            "detection_signals": ["second_request_desync"],
            "normal_status": "HTTP/1.1 200 OK",
            "attack_status": "HTTP/1.1 504", "normal_duration_ms": 10,
            "attack_duration_ms": 3000, "payload_index": 1,
            "diagnostics": [], "payload": ""}


def _empty_smuggler():
    return {"available": True, "results": [], "exit_code": 0,
            "stdout": "", "stderr": ""}


def test_smugglex_candidate_is_tentative_never_confirmed():
    state = StateManager(tempfile.mkdtemp())
    module = HTTPSmuggling(state, _config({"h2": False, "h2c": False}))
    smuglex_result = {"available": True, "results": [_hit()],
                      "report_file": "r.json", "exit_code": 1,
                      "stdout": "", "stderr": "", "error": None}
    with patch("modules.http_smuggling.tool_available", return_value=True), \
         patch("modules.http_smuggling.smuggler_scan",
               return_value=_empty_smuggler()), \
         patch("modules.http_smuggling.smugglex_scan",
               return_value=smuglex_result), \
         patch.object(HTTPSmuggling, "_ambiguous",
                      lambda self, t: _always_ambiguous(self, t)), \
         patch.object(HTTPSmuggling, "_desync_oracle", new=_never_oracle):
        asyncio.run(module.run())

    findings = state.findings["findings"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["confidence"] == "TENTATIVE"
    assert finding["verified"] is False
    assert finding["severity"] == "MEDIUM"
    assert "not a confirmed" in finding["description"].lower()
    assert any("H2.CL" in line for line in finding["evidence"])
    assert any(item["type"] == "smugglex"
               for item in state.evidence["items"])


def test_smugglex_is_gated_by_opsec_ceiling():
    state = StateManager(tempfile.mkdtemp())
    module = HTTPSmuggling(state, _config(
        {"h2": False, "h2c": False}, opsec={"max_detectability": "medium"}))
    with patch("modules.http_smuggling.tool_available", return_value=True), \
         patch("modules.http_smuggling.smuggler_scan",
               return_value=_empty_smuggler()), \
         patch("modules.http_smuggling.smugglex_scan") as scan, \
         patch.object(HTTPSmuggling, "_ambiguous",
                      lambda self, t: _always_ambiguous(self, t)), \
         patch.object(HTTPSmuggling, "_desync_oracle", new=_never_oracle):
        asyncio.run(module.run())

    scan.assert_not_called()
    assert state.findings["findings"] == []


def test_smugglex_runs_on_strict_header_targets_for_h2_breadth():
    """Ambiguity pre-filter skips smuggler, but H2/H2C breadth still applies."""
    state = StateManager(tempfile.mkdtemp())
    module = HTTPSmuggling(state, _config({"h2": False, "h2c": False}))
    smuglex_result = {"available": True, "results": [_hit("H2.TE")],
                      "report_file": "", "exit_code": 1,
                      "stdout": "", "stderr": "", "error": None}

    async def strict(self, target):
        return False, "strict"

    async def no_h2(self, target):
        return False

    with patch("modules.http_smuggling.tool_available", return_value=True), \
         patch("modules.http_smuggling.smuggler_scan",
               return_value=_empty_smuggler()) as smuggler, \
         patch("modules.http_smuggling.smugglex_scan",
               return_value=smuglex_result), \
         patch.object(HTTPSmuggling, "_ambiguous", new=strict), \
         patch.object(HTTPSmuggling, "_h2_desync", new=no_h2), \
         patch.object(HTTPSmuggling, "_h2c_desync", new=no_h2):
        asyncio.run(module.run())

    smuggler.assert_not_called()
    assert state.findings["findings"][0]["title"].endswith("(smugglex): https://example.test")


def test_smugglex_can_be_switched_off():
    state = StateManager(tempfile.mkdtemp())
    module = HTTPSmuggling(state, _config(
        {"h2": False, "h2c": False, "smugglex": False}))
    with patch("modules.http_smuggling.tool_available", return_value=True), \
         patch("modules.http_smuggling.smuggler_scan",
               return_value=_empty_smuggler()), \
         patch("modules.http_smuggling.smugglex_scan") as scan, \
         patch.object(HTTPSmuggling, "_ambiguous",
                      lambda self, t: _always_ambiguous(self, t)), \
         patch.object(HTTPSmuggling, "_desync_oracle", new=_never_oracle):
        asyncio.run(module.run())
    scan.assert_not_called()


def test_format_smugglex_candidate_keeps_signals_and_timing():
    line = format_smugglex_candidate(_hit("H2.TE"))
    assert line.startswith("H2.TE")
    assert "confidence=high" in line
    assert "second_request_desync" in line
    assert "ms=10->3000" in line
