"""I11 — Prowler / Trivy / Checkov wrappers and the gated supplied_audit module."""

import asyncio
import json
import tempfile
from pathlib import Path

import pytest

import modules.supplied_audit as supplied_module
from modules.supplied_audit import (
    SuppliedAudit,
    provider_credentials_present,
)
from state.manager import StateManager
from tools import external
from tools.external import (
    checkov_scan,
    grype_scan,
    osv_scanner_scan,
    syft_scan,
    parse_checkov_report,
    parse_grype_report,
    parse_osv_scanner_report,
    parse_prowler_report,
    parse_trivy_report,
    prowler_scan,
    trivy_scan,
)

@pytest.fixture(autouse=True)
def _no_network_intel(monkeypatch):
    async def no_kev(cves, config=None):
        return {}
    async def no_epss(cves):
        return {}
    monkeypatch.setattr(supplied_module, "kev_lookup_cves", no_kev)
    monkeypatch.setattr(supplied_module, "epss_score", no_epss)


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


GRYPE = {"matches": [{
    "vulnerability": {
        "id": "CVE-2026-4242", "severity": "High",
        "description": "bad package", "dataSource": "https://example.test/cve",
        "namespace": "github:language:python", "risk": 0.8,
        "fix": {"versions": ["2.0.0"], "state": "fixed"},
    },
    "matchDetails": [{"type": "exact-direct-match"}],
    "artifact": {"name": "requests", "version": "1.0.0",
                 "locations": [{"path": "requirements.txt"}]},
}]}

OSV_SCANNER = {"results": [{
    "source": {"path": "/app/package-lock.json", "type": "lockfile"},
    "packages": [{
        "package": {"name": "lodash", "version": "4.17.20",
                    "ecosystem": "npm"},
        "vulnerabilities": [{
            "id": "GHSA-test-0001", "aliases": ["CVE-2021-23337"],
            "summary": "Command injection", "details": "bad lodash",
            "database_specific": {"severity": "HIGH"},
            "affected": [{"ranges": [{"events": [{"fixed": "4.17.21"}]}]}],
        }],
    }],
}]}


def test_parse_grype_flattens_matches_and_match_type():
    rows = parse_grype_report(GRYPE)
    assert len(rows) == 1
    row = rows[0]
    assert row["id"] == "CVE-2026-4242"
    assert row["severity"] == "HIGH"
    assert row["package"] == "requests"
    assert row["installed"] == "1.0.0"
    assert row["fixed"] == "2.0.0"
    assert row["target"] == "requirements.txt"
    assert row["match_type"] == "exact-direct-match"
    assert parse_grype_report(None) == []


def test_parse_osv_scanner_flattens_packages_and_aliases():
    rows = parse_osv_scanner_report(OSV_SCANNER)
    assert len(rows) == 1
    row = rows[0]
    assert row["id"] == "GHSA-test-0001"
    assert row["cve"] == "CVE-2021-23337"
    assert row["severity"] == "HIGH"
    assert row["package"] == "lodash"
    assert row["installed"] == "4.17.20"
    assert row["fixed"] == "4.17.21"
    assert row["target"] == "/app/package-lock.json"
    assert parse_osv_scanner_report({}) == []


def test_grype_scan_args_and_report(monkeypatch, tmp_path):
    calls = []

    async def fake_run(args, timeout=120, stdin_data=""):
        calls.append(args)
        Path(args[args.index("--file") + 1]).write_text(
            json.dumps(GRYPE), encoding="utf-8")
        return {"stdout": "", "stderr": "", "exit_code": 2, "error": None}

    monkeypatch.setattr(external, "tool_available", lambda name: True)
    monkeypatch.setattr(external, "run_command", fake_run)
    result = asyncio.run(grype_scan("requirements.txt",
                                    output_dir=str(tmp_path)))
    args = calls[0]
    assert args[:3] == ["grype", "requirements.txt", "-o"]
    assert "json" in args and "--file" in args and "--quiet" in args
    assert len(result["results"]) == 1
    assert result["results"][0]["id"] == "CVE-2026-4242"


def test_osv_scanner_scan_source_args_and_report(monkeypatch, tmp_path):
    calls = []
    project = tmp_path / "project"
    project.mkdir()

    async def fake_run(args, timeout=120, stdin_data=""):
        calls.append(args)
        Path(args[args.index("--output-file") + 1]).write_text(
            json.dumps(OSV_SCANNER), encoding="utf-8")
        return {"stdout": "", "stderr": "", "exit_code": 1, "error": None}

    monkeypatch.setattr(external, "tool_available", lambda name: True)
    monkeypatch.setattr(external, "run_command", fake_run)
    result = asyncio.run(osv_scanner_scan(
        str(project), output_dir=str(tmp_path)))
    args = calls[0]
    assert args[:2] == ["osv-scanner", "scan"]
    assert "--format" in args and "json" in args
    assert "-r" in args and str(project) in args
    assert result["scan_type"] == "source"
    assert len(result["results"]) == 1
    assert result["results"][0]["cve"] == "CVE-2021-23337"


def test_grype_and_osv_wrappers_missing_tool(monkeypatch, tmp_path):
    monkeypatch.setattr(external, "tool_available", lambda name: False)
    assert asyncio.run(grype_scan("x"))["available"] is False
    assert asyncio.run(osv_scanner_scan(str(tmp_path)))["available"] is False


def test_module_runs_grype_and_osv_candidate_only(monkeypatch, tmp_path):
    target = tmp_path / "requirements.txt"
    target.write_text("requests==1.0.0", encoding="utf-8")
    state = _state()
    module = SuppliedAudit(state, _config(
        grype_targets=[str(target)], osv_targets=[str(target)]))

    async def fake_grype(target, **kwargs):
        return {"available": True, "results": parse_grype_report(GRYPE),
                "report_file": "g.json", "exit_code": 2, "stderr": "",
                "error": None}

    async def fake_osv(target, **kwargs):
        return {"available": True, "results": parse_osv_scanner_report(OSV_SCANNER),
                "report_file": "o.json", "scan_type": "source",
                "exit_code": 1, "stderr": "", "error": None}

    monkeypatch.setattr(supplied_module, "grype_scan", fake_grype)
    monkeypatch.setattr(supplied_module, "osv_scanner_scan", fake_osv)

    assert asyncio.run(module.run()) == "done"
    findings = state.findings["findings"]
    assert len(findings) == 2
    assert all(f["confidence"] == "TENTATIVE" for f in findings)
    assert all(f["verified"] is False for f in findings)
    assert {f["category"] for f in findings} == {"Vulnerability Scan"}
    titles = {f["title"] for f in findings}
    assert any("Grype vulnerability" in title for title in titles)
    assert any("OSV-Scanner" in title for title in titles)
    evidence_types = {item["type"] for item in state.evidence["items"]}
    assert {"grype", "osv_scanner"} <= evidence_types
    summary = state.get_assets_by_type("supplied_audit")[0]
    assert summary["attrs"]["grype_targets"] == 1
    assert summary["attrs"]["osv_targets"] == 1


SYFT_SBOM = {"bomFormat": "CycloneDX", "components": [
    {"name": "requests", "version": "1.0.0"},
    {"name": "urllib3", "version": "2.0.0"},
]}


def test_syft_scan_args_and_sbom_component_count(monkeypatch, tmp_path):
    calls = []

    async def fake_run(args, timeout=120, stdin_data=""):
        calls.append(args)
        out = args[args.index("-o") + 1].split("=", 1)[1]
        Path(out).write_text(json.dumps(SYFT_SBOM), encoding="utf-8")
        return {"stdout": "", "stderr": "", "exit_code": 0, "error": None}

    monkeypatch.setattr(external, "tool_available", lambda name: True)
    monkeypatch.setattr(external, "run_command", fake_run)
    result = asyncio.run(syft_scan("image:demo", output_dir=str(tmp_path)))
    args = calls[0]
    assert args[:2] == ["syft", "image:demo"]
    assert "-o" in args and args[args.index("-o") + 1].startswith(
        "cyclonedx-json=")
    assert result["available"] is True
    assert result["components"] == 2
    assert Path(result["sbom_file"]).is_file()


def test_module_dedupes_and_enriches_trivy_grype_osv(monkeypatch, tmp_path):
    target = tmp_path / "requirements.txt"
    target.write_text("requests==1.0.0", encoding="utf-8")
    state = _state()
    module = SuppliedAudit(state, _config(
        trivy_targets=[str(target)], grype_targets=[str(target)],
        osv_targets=[str(target)]))

    async def fake_trivy(target, **kwargs):
        return {"available": True, "results": parse_trivy_report(TRIVY),
                "report_file": "t.json", "exit_code": 0, "stderr": "",
                "error": None}

    async def fake_grype(target, **kwargs):
        return {"available": True, "results": parse_grype_report(GRYPE),
                "report_file": "g.json", "exit_code": 2, "stderr": "",
                "error": None}

    async def fake_osv(target, **kwargs):
        return {"available": True,
                "results": parse_osv_scanner_report(OSV_SCANNER),
                "report_file": "o.json", "scan_type": "source",
                "exit_code": 1, "stderr": "", "error": None}

    async def fake_kev(cves, config=None):
        return {"CVE-2026-0001": {"cve": "CVE-2026-0001"}}

    async def fake_epss(cves):
        return {cve: {"epss": 0.42} for cve in cves}

    monkeypatch.setattr(supplied_module, "trivy_scan", fake_trivy)
    monkeypatch.setattr(supplied_module, "grype_scan", fake_grype)
    monkeypatch.setattr(supplied_module, "osv_scanner_scan", fake_osv)
    monkeypatch.setattr(supplied_module, "kev_lookup_cves", fake_kev)
    monkeypatch.setattr(supplied_module, "epss_score", fake_epss)

    assert asyncio.run(module.run()) == "done"
    vuln_findings = [f for f in state.findings["findings"]
                     if f["category"] == "Vulnerability Scan"]
    # TRIVY/GRYPE/OSV fixtures each name a different CVE except GRYPE's
    # CVE-2026-4242; add a matching trivy row in a second pass is covered by
    # the direct dedupe test below.
    assert len(vuln_findings) == 3
    assert all(f["confidence"] == "TENTATIVE" for f in vuln_findings)
    assert all(f["verified"] is False for f in vuln_findings)
    # CVE-2026-4242 is only in Grype here; it gets EPSS enrichment.
    grype_finding = next(f for f in vuln_findings
                         if "Grype" in f["title"])
    assert grype_finding["intelligence"]["epss"] == 0.42


def test_dedupe_merges_same_cve_and_artifact_across_tools():
    base = {
        "id": "CVE-2026-4242", "cves": ["CVE-2026-4242"],
        "target": "/tmp/app", "package": "requests", "installed": "1.0.0",
        "fixed": "2.0.0", "severity": "MEDIUM", "title": "Trivy vuln",
        "description": "trivy", "evidence": ["trivy evidence"],
        "evidence_ids": ["e1"], "remediation": "upgrade",
        "sources": ["trivy"], "intelligence": {},
    }
    grype = {**base, "severity": "HIGH", "title": "Grype vuln",
             "description": "grype detail", "evidence": ["grype evidence"],
             "evidence_ids": ["e2"], "sources": ["grype"]}
    osv = {**base, "id": "GHSA-aaaa", "cves": ["CVE-2026-4242"],
           "evidence": ["osv evidence"], "evidence_ids": ["e3"],
           "sources": ["osv_scanner"]}
    merged = SuppliedAudit._merge_records([base, grype, osv])
    assert len(merged) == 1
    record = merged[0]
    assert record["sources"] == ["trivy", "grype", "osv_scanner"]
    assert record["severity"] == "HIGH"
    assert record["evidence_ids"] == ["e1", "e2", "e3"]
    assert record["fixed"] == "2.0.0"
    assert len(record["evidence"]) == 3


def test_module_syft_sbom_feeds_grype_when_no_explicit_target(
        monkeypatch, tmp_path):
    target = tmp_path / "requirements.txt"
    target.write_text("requests==1.0.0", encoding="utf-8")
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(SYFT_SBOM), encoding="utf-8")
    state = _state()
    module = SuppliedAudit(state, _config(syft_targets=[str(target)]))
    grype_targets = []

    async def fake_syft(target, **kwargs):
        return {"available": True, "sbom_file": str(sbom),
                "format": "cyclonedx-json", "components": 2,
                "exit_code": 0, "stderr": "", "error": None}

    async def fake_grype(target, **kwargs):
        grype_targets.append(target)
        return {"available": True, "results": parse_grype_report(GRYPE),
                "report_file": "g.json", "exit_code": 2, "stderr": "",
                "error": None}

    async def fake_osv(target, **kwargs):
        return {"available": True, "results": [],
                "report_file": "o.json", "scan_type": "source",
                "exit_code": 0, "stderr": "", "error": None}

    monkeypatch.setattr(supplied_module, "syft_scan", fake_syft)
    monkeypatch.setattr(supplied_module, "grype_scan", fake_grype)
    monkeypatch.setattr(supplied_module, "osv_scanner_scan", fake_osv)

    assert asyncio.run(module.run()) == "done"
    assert grype_targets == [str(sbom)]
    evidence_types = {item["type"] for item in state.evidence["items"]}
    assert {"syft", "grype", "osv_scanner"} <= evidence_types
    summary = state.get_assets_by_type("supplied_audit")[0]
    assert summary["attrs"]["sboms"] == 1
    assert summary["attrs"]["syft_targets"] == 1
