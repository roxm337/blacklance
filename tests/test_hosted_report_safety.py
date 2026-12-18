"""Offline isolation and disclosure checks for multi-tenant assessment reports."""
import json
from pathlib import Path

import pytest

from core.probe_targets import in_scope_url
from core.reporting import build_report_bundle, write_report_bundle
from core.results import OperationsLedger, Outcome, ResultKind
from state.manager import StateManager

HOST = "instance.lab.example.test"
BASE = f"https://{HOST}/"
OTHER = "https://other.lab.example.test/"


def add(state, **fields):
    state.add_finding(title="Local fixture", category="Test", description="Example",
                      severity="INFO", confidence="TENTATIVE", **fields)


@pytest.mark.parametrize("host", [
    "lab.example.test", "example.test", "other.lab.example.test",
    HOST + ".invalid", "LAB.EXAMPLE.TEST.",
])
def test_instance_does_not_grant_access_to_other_hosts(host):
    assert not in_scope_url(f"https://{host}/", BASE, HOST)
    assert in_scope_url(BASE, BASE, HOST)
    assert in_scope_url("https://lab.example.test/", BASE, "lab.example.test")


@pytest.mark.parametrize("fields", [
    {"asset_keys": [OTHER]},
    {"asset_keys": ["url:" + OTHER.upper()]},
    {"asset_keys": ["url:https://lab.example.test/"]},
    {"verification": {"bypass_url": OTHER}},
])
def test_foreign_only_record_excluded(tmp_path, fields):
    state = StateManager(str(tmp_path))
    add(state, **fields)
    bundle = build_report_bundle(state, HOST)
    assert bundle["findings"] == []
    assert bundle["summary"]["out_of_target_filtered"] == 1


@pytest.mark.parametrize("flag", ["false", "true", 1, ["yes"]])
def test_only_a_boolean_can_mark_a_record_verified(tmp_path, flag):
    state = StateManager(str(tmp_path))
    add(state, verified=flag, asset_keys=["url:" + BASE])
    row = state.findings["findings"][0]
    assert row["verified"] is False
    row["verified"] = flag  # Legacy or manually edited state.
    paths = write_report_bundle(state, HOST)
    summary = json.loads(Path(paths["summary"]).read_text())
    assert summary["risk"]["top_findings"][0]["verified"] is False
    assert summary["findings"][0]["verified"] is False
    assert json.loads(Path(paths["defectdojo"]).read_text())["findings"][0]["verified"] is False
    result = json.loads(Path(paths["sarif"]).read_text())["runs"][0]["results"][0]
    assert result["properties"]["verified"] is False
    assert row["verified"] == flag


def test_candidate_operation_does_not_create_a_report_finding(tmp_path):
    state = StateManager(str(tmp_path))
    ledger = OperationsLedger(tmp_path / "operations.jsonl")
    try:
        op = ledger.start({"id": "fixture"}, target=BASE + "?sessionId=sample-private")
        op.finish(Outcome.COMPLETED, ResultKind.CANDIDATE)
        assert ledger.verify()["ok"]
        assert ledger.read_records()[-1]["result_kind"] == "candidate"
        assert "sample-private" not in ledger.path.read_text()
    finally:
        ledger.close()
    paths = write_report_bundle(state, HOST)
    assert json.loads(Path(paths["summary"]).read_text())["summary"]["findings"] == 0


def test_session_values_do_not_reach_reports_or_history(tmp_path):
    state = StateManager(str(tmp_path))
    first = BASE + "?sessionId=sample-private-a&tab=recent"
    for url in (first, first.replace("-a&", "-b&")):
        state.add_asset("url", "url:" + url, url)
    add(state, asset_keys=["url:" + first], evidence=["Authorization: Basic sample-private-c"],
        verification={"url": first, "headers": {"Cookie": "sample-private-d"}})
    for _ in range(2):
        paths = write_report_bundle(state, HOST)
        for kind in ("report", "executive_summary", "summary", "findings", "sarif",
                     "defectdojo", "regression"):
            assert "sample-private" not in Path(paths[kind]).read_text(), kind
        persisted = (tmp_path / "findings_history.json").read_text()
        assert "sample-private" not in persisted
        history = json.loads(persisted)
        assert len(history["assets"]) == 2
        assert all(item["occurrences"] == 1 for item in history["assets"].values())
        sarif = json.loads(Path(paths["sarif"]).read_text())["runs"][0]["results"][0]
        dojo = json.loads(Path(paths["defectdojo"]).read_text())["findings"][0]
        assert sarif["partialFingerprints"]["osintAgent/v1"] == dojo["unique_id_from_tool"]
        assert dojo["unique_id_from_tool"] in history["findings"]
        assert "tab=recent" in dojo["component_name"]
    assert state.assets["nodes"][0]["value"] == first
    assert state.findings["findings"][0]["verification"]["url"] == first


def test_report_keeps_counts_numeric_for_sensitive_asset_types(tmp_path):
    state = StateManager(str(tmp_path))
    state.add_asset("secret", "secret:sample-private", "sample-private")
    paths = write_report_bundle(state, HOST)
    doc = json.loads(Path(paths["summary"]).read_text())
    assert doc["assets"]["counts_by_type"]["secret"] == 1
    assert "sample-private" not in json.dumps(doc)
    assert "sample-private" not in Path(paths["regression"]).read_text()
    assert "sample-private" not in (tmp_path / "findings_history.json").read_text()


def test_old_asset_history_preserves_identity_when_redacted(tmp_path):
    state = StateManager(str(tmp_path))
    url = BASE + "?sessionId=sample-private"
    key = "url:" + url
    state.add_asset("url", key, url)
    history = tmp_path / "findings_history.json"
    history.write_text(json.dumps({"version": 2, "findings": {}, "assets": {
        key: {"first_seen": "old", "value": url, "occurrences": 3}}}))
    write_report_bundle(state, HOST)
    assert "sample-private" not in history.read_text()
    entries = list(json.loads(history.read_text())["assets"].values())
    assert len(entries) == 1
    assert entries[0]["first_seen"] == "old" and entries[0]["occurrences"] == 4


def test_attachment_input_scrubbed_without_altering_evidence(tmp_path):
    from core.poc import _load_evidence

    state = StateManager(str(tmp_path))
    ref = state.add_evidence("fixture", "json", "local", {
        "url": BASE + "?sessionId=sample-private",
        "headers": {"Authorization": "Basic sample-private"},
        "label": "visible",
    })
    copy = _load_evidence(state, {"evidence_refs": [ref]})
    assert copy[0]["label"] == "visible"
    assert "sample-private" not in json.dumps(copy)
    assert state.verify_evidence(ref)["ok"]
