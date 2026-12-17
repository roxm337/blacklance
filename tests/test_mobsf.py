"""I10 — MobSF REST-only client, ephemeral lifecycle and module plug."""

import asyncio
import tempfile
from pathlib import Path

import httpx

import modules.mobsf_audit as mobsf_module
from modules.mobsf_audit import MobSFMobileAudit
from state.manager import StateManager
from tools import mobsf
from tools.mobsf import (
    is_mobile_artifact,
    parse_mobsf_report,
    scan_artifact,
    start_ephemeral_mobsf,
    stop_ephemeral_mobsf,
)

REPORT = {
    "scan_type": "apk",
    "appsec": [
        {"title": "Exported Activity", "description": "Activity is exported",
         "severity": "high", "cwe": "CWE-926", "masvs": "MSTG-PLATFORM-1",
         "evidence": "android:exported=true"},
        {"title": "Weak TLS", "desc": "Allows TLS 1.0", "stat": "warning",
         "evidence": "usesCleartextTraffic"},
        {"title": "App is signed", "description": "ok", "severity": "secure"},
    ],
}


def _artifact(suffix=".apk"):
    path = Path(tempfile.mkdtemp()) / f"target{suffix}"
    path.write_bytes(b"PK\x03\x04fake-apk")
    return path


def test_artifact_type_gate_and_bare_auth_header():
    assert is_mobile_artifact("app.apk") is True
    assert is_mobile_artifact("app.IPA") is True
    assert is_mobile_artifact("notes.txt") is False
    assert mobsf._auth_headers("secret123") == {"Authorization": "secret123"}
    assert mobsf._auth_headers("") == {}


def test_parse_mobsf_report_flattens_buckets_and_list():
    findings = parse_mobsf_report(REPORT)
    assert [f["title"] for f in findings] == [
        "Exported Activity", "Weak TLS", "App is signed"]
    assert findings[0]["severity"] == "high"
    assert findings[1]["severity"] == "warning"
    assert findings[0]["cwe"] == "CWE-926"

    as_list = parse_mobsf_report({"appsec": [
        {"title": "Only", "severity": "high"}]})
    assert as_list[0]["title"] == "Only"
    assert parse_mobsf_report(None) == []
    assert parse_mobsf_report({"appsec": "garbage"}) == []


def test_scan_artifact_refuses_wrong_type_or_missing_key(monkeypatch):
    txt = _artifact(".txt")
    result = asyncio.run(scan_artifact(str(txt), api_key="k"))
    assert result["available"] is False
    assert "only .apk or .ipa" in result["error"]

    apk = _artifact(".apk")
    monkeypatch.delenv("MOBSF_API_KEY", raising=False)
    result = asyncio.run(scan_artifact(str(apk), api_key=""))
    assert result["available"] is False
    assert "API key required" in result["error"]


def test_scan_artifact_uploads_scans_and_deletes(monkeypatch):
    apk = _artifact(".apk")
    seen = {"upload": [], "scan": [], "delete": [], "timeouts": []}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/v1/upload":
            seen["upload"].append(dict(request.headers))
            return httpx.Response(200, json={"hash": "abc123",
                                             "scan_type": "apk"})
        if path == "/api/v1/scan":
            seen["scan"].append(dict(request.headers))
            return httpx.Response(200, json=REPORT)
        if path == "/api/v1/delete_scan":
            seen["delete"].append(dict(request.headers))
            return httpx.Response(200, json={"status": "deleted"})
        return httpx.Response(404)

    def fake_client(timeout):
        seen["timeouts"].append(timeout)
        return httpx.AsyncClient(transport=httpx.MockTransport(handler))

    monkeypatch.setattr(mobsf, "_new_client", fake_client)
    result = asyncio.run(scan_artifact(
        str(apk), base_url="http://mobsf.test", api_key="secret"))

    assert result["available"] is True
    assert result["hash"] == "abc123"
    assert result["cleanup"]["delete_scan"] is True
    assert len(result["findings"]) == 3
    assert seen["timeouts"] == [900.0]
    for call in seen["upload"] + seen["scan"] + seen["delete"]:
        assert call.get("authorization") == "secret"
    assert len(seen["delete"]) == 1


def test_scan_artifact_ephemeral_container_lifecycle(monkeypatch):
    apk = _artifact(".apk")

    async def fake_start(**kwargs):
        return {"available": True, "container": "osint-mobsf-test",
                "base_url": "http://127.0.0.1:9999", "error": None}

    stopped = []

    async def fake_stop(name):
        stopped.append(name)
        return True

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/upload":
            return httpx.Response(200, json={"hash": "h1", "scan_type": "apk"})
        if request.url.path == "/api/v1/scan":
            return httpx.Response(200, json=REPORT)
        if request.url.path == "/api/v1/delete_scan":
            return httpx.Response(200, json={"status": "deleted"})
        return httpx.Response(404)

    monkeypatch.setattr(mobsf, "start_ephemeral_mobsf", fake_start)
    monkeypatch.setattr(mobsf, "stop_ephemeral_mobsf", fake_stop)
    monkeypatch.setattr(mobsf, "_new_client", lambda timeout: httpx.AsyncClient(
        transport=httpx.MockTransport(handler)))

    result = asyncio.run(scan_artifact(str(apk), api_key="k"))
    assert result["available"] is True
    assert stopped == ["osint-mobsf-test"]
    assert result["cleanup"]["ephemeral_container"] == "osint-mobsf-test"
    assert result["cleanup"]["container_removed"] is True
    assert result["cleanup"]["delete_scan"] is True


def test_ephemeral_start_and_stop_use_docker_lifecycle(monkeypatch):
    calls = []

    async def fake_docker(args, timeout=60):
        calls.append(args)
        if args and args[0] == "run":
            return {"exit_code": 0, "stdout": "containerid\n", "stderr": "",
                    "error": None}
        return {"exit_code": 0, "stdout": "", "stderr": "", "error": None}

    async def ready(base_url, timeout=120):
        return True

    monkeypatch.setattr(mobsf, "_docker", fake_docker)
    monkeypatch.setattr(mobsf, "_wait_ready", ready)

    started = asyncio.run(start_ephemeral_mobsf())
    assert started["available"] is True
    run_args = calls[0]
    assert run_args[:4] == ["run", "-d", "--rm", "--name"]
    assert "-p" in run_args and started["base_url"].startswith("http://127.0.0.1:")
    assert asyncio.run(stop_ephemeral_mobsf(started["container"])) is True
    assert calls[-1] == ["rm", "-f", started["container"]]


# ── module plug ─────────────────────────────────────────────────

def _state():
    return StateManager(str(Path(tempfile.mkdtemp()) / "acme.test"))


def _config(**module_cfg):
    return {"target": {"domain": "acme.test", "base_url": "https://acme.test"},
            "modules": {"mobsf_audit": dict(module_cfg)}, "paths": {},
            "auth": {}}


def test_module_skips_when_no_apk_ipa_artifact_in_scope():
    state = _state()
    status = asyncio.run(MobSFMobileAudit(state, _config(artifacts=[])).run())
    assert status == "skipped"
    skipped = [e for e in state.module["skipped"]
               if e.get("module_id") == "mobsf_audit"]
    assert skipped and "APK/IPA" in skipped[0]["reason"]


def test_module_files_tentative_candidates_and_evidence(monkeypatch):
    apk = _artifact(".apk")
    state = _state()
    module = MobSFMobileAudit(state, _config(
        artifacts=[str(apk)], api_key="k", base_url="http://mobsf.test"))

    async def fake_scan(path, **kwargs):
        return {
            "available": True, "hash": "abc123", "scan_type": "apk",
            "report": REPORT, "findings": parse_mobsf_report(REPORT),
            "cleanup": {"delete_scan": True, "ephemeral_container": "",
                        "container_removed": True},
            "error": None,
        }

    monkeypatch.setattr(mobsf_module, "scan_artifact", fake_scan)
    assert asyncio.run(module.run()) == "done"
    findings = state.findings["findings"]
    # 'secure' bucket skipped; high + warning become candidates.
    assert len(findings) == 2
    assert all(f["confidence"] == "TENTATIVE" for f in findings)
    assert all(f["verified"] is False for f in findings)
    assert {f["severity"] for f in findings} == {"HIGH", "MEDIUM"}
    assert any(item["type"] == "mobsf" for item in state.evidence["items"])
    assert state.get_assets_by_type("mobsf_scan")


def test_module_requires_api_key(monkeypatch):
    monkeypatch.delenv("MOBSF_API_KEY", raising=False)
    apk = _artifact(".apk")
    state = _state()
    status = asyncio.run(MobSFMobileAudit(state, _config(
        artifacts=[str(apk)], api_key="")).run())
    assert status == "skipped"
    skipped = [e for e in state.module["skipped"]
               if e.get("module_id") == "mobsf_audit"]
    assert skipped and "API key" in skipped[0]["reason"]
