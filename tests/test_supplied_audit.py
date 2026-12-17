"""I11 — Prowler / Trivy / Checkov wrappers and the gated supplied_audit module."""

import asyncio
import json
import tempfile
from pathlib import Path

import modules.supplied_audit as supplied_module
from modules.supplied_audit import (
    SuppliedAudit,
    provider_credentials_present,
)
from state.manager import StateManager
from tools import external
from tools.external import (
    checkov_scan,
    parse_checkov_report,
    parse_prowler_report,
    parse_trivy_report,
    prowler_scan,
    trivy_scan,
)

PROWLER = [
    {"status_code": "FAIL", "severity": "High", "status_detail": "Bucket public",
     "metadata": {"event_code": "s3_bucket_public"},
     "finding_info": {"title": "S3 bucket public"},
     "resources": [{"uid": "arn:aws:s3:::demo", "region": "eu-west-1"}],
     "cloud": {"account": {"uid": "111122223333"}}},
    {"status_code": "PASS", "severity": "High",
     "metadata": {"event_code": "s3_bucket_encryption"}},
]

TRIVY = {"Results": [{
    "Target": "app/requirements.txt",
    "Vulnerabilities": [{
        "VulnerabilityID": "CVE-2026-0001", "PkgName": "requests",
        "InstalledVersion": "2.0.0", "FixedVersion": "2.31.0",
        "Severity": "HIGH", "Title": "Requests flaw",
        "Description": "bad"}],
    "Misconfigurations": [{
        "ID": "AVD-KSV-0001", "Title": "Run as root",
        "Severity": "MEDIUM", "Message": "container runs as root"}],
}]}

CHECKOV = [{
    "check_type": "terraform",
    "results": {"failed_checks": [
        {"check_id": "CKV_AWS_1", "check_name": "No public S3",
         "severity": "HIGH", "file_path": "/main.tf",
         "resource": "aws_s3_bucket.demo"},
        {"check_id": "CKV_AWS_2", "check_name": "Encrypt S3"}]},
}]


def test_parse_prowler_keeps_only_fail_and_maps_fields():
    rows = parse_prowler_report(PROWLER)
    assert len(rows) == 1
    row = rows[0]
    assert row["check_id"] == "s3_bucket_public"
    assert row["severity"] == "HIGH"
    assert row["resource"] == "arn:aws:s3:::demo"
    assert row["account"] == "111122223333"
    assert parse_prowler_report(None) == []


def test_parse_trivy_flattens_vulns_and_misconfigs():
    rows = parse_trivy_report(TRIVY)
    assert [r["kind"] for r in rows] == ["vulnerability", "misconfiguration"]
    assert rows[0]["id"] == "CVE-2026-0001"
    assert rows[0]["severity"] == "HIGH"
    assert rows[0]["fixed"] == "2.31.0"
    assert rows[1]["severity"] == "MEDIUM"
    assert parse_trivy_report({}) == []


def test_parse_checkov_failed_checks_and_default_severity():
    rows = parse_checkov_report(CHECKOV)
    assert len(rows) == 2
    assert rows[0]["id"] == "CKV_AWS_1"
    assert rows[0]["severity"] == "HIGH"
    assert rows[1]["severity"] == "MEDIUM"


# ── wrappers ────────────────────────────────────────────────────

def test_prowler_scan_builds_args_and_reads_new_report(monkeypatch, tmp_path):
    calls = []

    async def fake_run(args, timeout=120, stdin_data=""):
        calls.append(args)
        out_dir = Path(args[args.index("-o") + 1])
        (out_dir / "prowler-output-osint-x.json-ocsf").write_text(
            json.dumps(PROWLER), encoding="utf-8")
        return {"stdout": "", "stderr": "", "exit_code": 3, "error": None}

    monkeypatch.setattr(external, "tool_available", lambda name: True)
    monkeypatch.setattr(external, "run_command", fake_run)
    result = asyncio.run(prowler_scan(
        "aws", profile="audit", output_dir=str(tmp_path),
        timeout=60, extra_args=["--severity", "high"]))

    args = calls[0]
    assert args[:3] == ["prowler", "aws", "-M"]
    assert "json-ocsf" in args
    assert "-F" in args and "-b" in args and "-z" in args
    assert args[args.index("-p") + 1] == "audit"
    assert "--severity" in args
    assert result["results"][0]["check_id"] == "s3_bucket_public"
    assert result["report_file"].endswith(".json-ocsf")


def test_trivy_scan_args_and_report(monkeypatch, tmp_path):
    calls = []

    async def fake_run(args, timeout=120, stdin_data=""):
        calls.append(args)
        out_path = Path(args[args.index("--output") + 1])
        out_path.write_text(json.dumps(TRIVY), encoding="utf-8")
        return {"stdout": "", "stderr": "", "exit_code": 0, "error": None}

    monkeypatch.setattr(external, "tool_available", lambda name: True)
    monkeypatch.setattr(external, "run_command", fake_run)
    result = asyncio.run(trivy_scan(
        "app/requirements.txt", scan_type="fs", output_dir=str(tmp_path)))
    args = calls[0]
    assert args[:2] == ["trivy", "fs"]
    assert "--format" in args and "json" in args
    assert args[-1] == "app/requirements.txt"
    assert len(result["results"]) == 2


def test_checkov_scan_args_and_stdout_json(monkeypatch, tmp_path):
    calls = []

    async def fake_run(args, timeout=120, stdin_data=""):
        calls.append(args)
        return {"stdout": json.dumps(CHECKOV), "stderr": "",
                "exit_code": 1, "error": None}

    monkeypatch.setattr(external, "tool_available", lambda name: True)
    monkeypatch.setattr(external, "run_command", fake_run)
    result = asyncio.run(checkov_scan(
        str(tmp_path), framework="terraform"))
    args = calls[0]
    assert args[:3] == ["checkov", "-d", str(tmp_path)]
    assert args[args.index("-o") + 1] == "json"
    assert "--quiet" in args and "--compact" in args
    assert args[args.index("--framework") + 1] == "terraform"
    assert len(result["results"]) == 2


def test_wrappers_missing_tool(monkeypatch, tmp_path):
    monkeypatch.setattr(external, "tool_available", lambda name: False)
    assert asyncio.run(prowler_scan("aws"))["available"] is False
    assert asyncio.run(trivy_scan("x"))["available"] is False
    assert asyncio.run(checkov_scan(str(tmp_path)))["available"] is False


# ── module gating + filing ──────────────────────────────────────

def _state():
    return StateManager(str(Path(tempfile.mkdtemp()) / "acme.test"))


def _config(**module_cfg):
    return {"target": {"domain": "acme.test", "base_url": "https://acme.test"},
            "modules": {"supplied_audit": dict(module_cfg)},
            "paths": {}, "auth": {}}


def test_credentials_gate_only_runs_with_supplied_env(monkeypatch):
    for key in ("AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
                "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "AZURE_TENANT_ID",
                "GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_CLOUD_PROJECT"):
        monkeypatch.delenv(key, raising=False)
    assert provider_credentials_present("aws") is False
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIA")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
    assert provider_credentials_present("aws") is True
    assert provider_credentials_present("unknown") is False


def test_module_skips_without_supplied_inputs(monkeypatch):
    for key in ("AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.delenv(key, raising=False)
    state = _state()
    status = asyncio.run(SuppliedAudit(
        state, _config(prowler_provider="aws")).run())
    assert status == "skipped"
    skipped = [e for e in state.module["skipped"]
               if e.get("module_id") == "supplied_audit"]
    assert skipped and "supplied cloud credentials" in skipped[0]["reason"]


def test_module_runs_all_three_when_inputs_exist(monkeypatch, tmp_path):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIA")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
    iac = tmp_path / "iac"
    iac.mkdir()
    (iac / "main.tf").write_text("resource \"aws_s3_bucket\" \"demo\" {}")
    state = _state()
    module = SuppliedAudit(state, _config(
        prowler_provider="aws", trivy_targets=[str(tmp_path)],
        trivy_scan_type="fs", checkov_paths=[str(iac)]))

    async def fake_prowler(provider, **kwargs):
        return {"available": True, "results": parse_prowler_report(PROWLER),
                "report_file": "p.json", "exit_code": 3, "stderr": "",
                "error": None}

    async def fake_trivy(target, **kwargs):
        return {"available": True, "results": parse_trivy_report(TRIVY),
                "report_file": "t.json", "exit_code": 0, "stderr": "",
                "error": None}

    async def fake_checkov(path, **kwargs):
        return {"available": True, "results": parse_checkov_report(CHECKOV),
                "exit_code": 1, "stdout": "", "stderr": "", "error": None}

    monkeypatch.setattr(supplied_module, "prowler_scan", fake_prowler)
    monkeypatch.setattr(supplied_module, "trivy_scan", fake_trivy)
    monkeypatch.setattr(supplied_module, "checkov_scan", fake_checkov)

    assert asyncio.run(module.run()) == "done"
    findings = state.findings["findings"]
    assert all(f["confidence"] == "TENTATIVE" for f in findings)
    assert all(f["verified"] is False for f in findings)
    assert {f["category"] for f in findings} == {
        "Cloud Posture", "Vulnerability Scan", "Infrastructure as Code"}
    evidence_types = {item["type"] for item in state.evidence["items"]}
    assert {"prowler", "trivy", "checkov"} <= evidence_types
    assert state.get_assets_by_type("supplied_audit")


def test_module_disabled_skips_before_any_tool(monkeypatch):
    state = _state()
    status = asyncio.run(SuppliedAudit(
        state, _config(enabled=False, prowler_provider="aws")).run())
    assert status == "skipped"
    assert not any(item["type"] == "prowler"
                   for item in state.evidence["items"])
