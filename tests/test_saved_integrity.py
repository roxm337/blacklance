"""Offline regression checks for saved records and evidence custody."""
import csv
import json
import os
from pathlib import Path
import sys

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox

from core.assessments import AssessmentStore
from core.evidence_manifest import ANCHOR_NAME, MANIFEST_NAME, verify_manifest, write_manifest
from core.reporting import write_report_bundle
from gui.app import MainWindow
from gui.review import ReviewTotals
from state.manager import StateManager


@pytest.fixture
def window(tmp_path, monkeypatch):
    app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(QMessageBox, "warning", lambda *args: None)
    monkeypatch.setattr(QMessageBox, "information", lambda *args: None)
    w = MainWindow()
    w._settings = QSettings(str(tmp_path / "gui.ini"), QSettings.IniFormat)
    w.output_dir = tmp_path / "records"
    w.target_input.setText("studio.test")
    w._target_reload_timer.stop()
    w._load_findings([{"id": "A"}, {"id": "B"}])
    yield w
    w.close()
    app.processEvents()


def test_missing_commit_never_reloads_compatibility_files(window):
    store = AssessmentStore(window.output_dir, "studio.test")
    entry = store.create()
    state = StateManager(str(entry.directory))
    state.add_finding("Old export", "LOW", "FIRM", "Example", "Sample")
    state.save()
    window._refresh_assessments(preferred=entry.id)
    state.snapshot_file.unlink()
    window.load_results()
    assert not window.current_findings
    assert "snapshot.json" in window._read_errors
    with pytest.raises(ValueError):
        StateManager(str(entry.directory))


def test_invalid_utf8_keeps_previous_generation(window):
    store = AssessmentStore(window.output_dir, "studio.test")
    entry = store.create()
    state = StateManager(str(entry.directory))
    state.add_finding("Old export", "LOW", "FIRM", "Example", "Sample")
    state.save()
    window._refresh_assessments(preferred=entry.id)
    window.load_results()
    state.snapshot_file.write_bytes(b"\xff")
    window.load_results()
    assert window.current_findings[0]["title"] == "Old export"
    assert "snapshot.json" in window._read_errors


def test_failed_verdict_save_never_reports_success(window, monkeypatch):
    window.findings_table.selectAll()
    def fail(*args):
        raise OSError("disk full")
    monkeypatch.setattr(os, "replace", fail)
    window._apply_verdict_action("true_positive")
    assert not window._triage
    assert "true positive" not in window.statusBar().currentMessage()
    assert not window._triage_path().exists()


def test_batch_is_one_commit(window, monkeypatch):
    window.findings_table.selectAll()
    writes = []
    original = os.replace
    def record(source, destination):
        writes.append(destination)
        original(source, destination)
    monkeypatch.setattr(os, "replace", record)
    window._apply_verdict_action("false_positive")
    assert writes == [window._triage_path()]
    assert set(json.loads(window._triage_path().read_text())) == {"A", "B"}


def test_external_edits_and_corruption_are_not_overwritten(window):
    path = window._triage_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('{"B":{"note":"keep"}}')
    window._set_finding_verdict(window.current_findings[0], "true_positive")
    assert json.loads(path.read_text())["B"]["note"] == "keep"
    path.write_text('{"A":{"verdict":"out_of_scope"}}')
    window._set_finding_verdict(window.current_findings[0], "false_positive")
    assert json.loads(path.read_text())["A"]["verdict"] == "out_of_scope"
    path.write_text("{broken")
    window._load_findings(window.current_findings)
    window._set_finding_verdict(window.current_findings[0], "false_positive")
    assert path.read_text() == "{broken"


def test_delayed_edit_cannot_cross_selection(window):
    before = window.current_findings[0]
    window.target_input.setText("other.test")
    window._set_finding_verdict(before, "true_positive")
    assert not window._triage_path().exists()
    window._load_findings([{"id": "A"}])
    window._set_finding_verdict(before, "true_positive")
    assert not window._triage_path().exists()


def test_clearing_embedded_decision_survives_reload(window):
    store = AssessmentStore(window.output_dir, "studio.test")
    entry = store.create()
    state = StateManager(str(entry.directory))
    state.add_finding("Saved", "LOW", "FIRM", "Example", "Sample")
    state.findings["findings"][0]["triage"] = {"verdict": "false_positive"}
    state.save()
    window._refresh_assessments(preferred=entry.id)
    window.load_results()
    assert window._verdict_of(window.current_findings[0]) == "false_positive"
    window._set_finding_verdict(window.current_findings[0], "")
    window.load_results()
    assert window._verdict_of(window.current_findings[0]) == ""
    assert ReviewTotals.load(store, entry.id).reviewed == 0


def test_unavailable_or_malformed_anchor_is_not_verification(tmp_path):
    state = StateManager(str(tmp_path))
    write_manifest(state)
    assert not verify_manifest(state, anchor_path=tmp_path / "missing")["ok"]
    (tmp_path / ANCHOR_NAME).write_text("[]")
    assert not verify_manifest(state)["ok"]


def test_evidence_links_cannot_escape_or_change(window, tmp_path, monkeypatch):
    directory = window._assessment_dir()
    state = StateManager(str(directory))
    reference = state.add_evidence("studio", "json", "sample", {"ok": True})
    state.save()
    item = state.evidence["items"][0]
    window.current_evidence = state.evidence
    opened = []
    monkeypatch.setattr("gui.app.QDesktopServices.openUrl", lambda url: opened.append(url))
    path = directory / item["path"]
    path.write_text("{}")
    window._open_finding_evidence({"evidence_refs": [reference]})
    assert not opened
    outside = tmp_path / "outside.json"
    outside.write_text("{}")
    path.unlink()
    path.symlink_to(outside)
    item.pop("sha256")
    window._open_finding_evidence({"evidence_refs": [reference]})
    assert not opened
    docs, unreadable = window._read_evidence_payloads([item], "json", 10)
    assert not docs and unreadable == 1


def test_report_cannot_rebaseline_changed_evidence(tmp_path):
    state = StateManager(str(tmp_path))
    state.add_evidence("example", "json", "sample", {"version": 1})
    state.save()
    paths = write_report_bundle(state, "studio.test")
    previous = {path: path.read_bytes() for path in (
        Path(paths["report"]), tmp_path / MANIFEST_NAME, tmp_path / ANCHOR_NAME,
        tmp_path / "findings_history.json")}
    (tmp_path / state.evidence["items"][0]["path"]).write_text("{}")
    with pytest.raises(ValueError, match="evidence"):
        write_report_bundle(state, "studio.test")
    with pytest.raises(ValueError, match="evidence"):
        write_manifest(state)
    for path, data in previous.items():
        assert path.read_bytes() == data


def test_sweep_cannot_follow_replaced_evidence_directory(tmp_path):
    state = StateManager(str(tmp_path / "assessment"))
    elsewhere = tmp_path / "unrelated"
    state.evidence_dir.rename(elsewhere)
    sentinel = elsewhere / "EVIDENCE-0001-example.json"
    sentinel.write_text("must survive")
    state.evidence_dir.symlink_to(elsewhere, target_is_directory=True)
    with pytest.raises(ValueError):
        state.prune_orphan_evidence(min_age_seconds=0)
    assert sentinel.read_text() == "must survive"
    with pytest.raises(ValueError):
        state.add_evidence("example", "json", "sample", {})
    assert list(elsewhere.iterdir()) == [sentinel]


def test_csv_text_and_failed_replace(window, tmp_path, monkeypatch):
    output = tmp_path / "review.csv"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a: (str(output), ""))
    window._load_findings([{"id": "A", "title": "  =1+1", "description": "@label",
                            "risk_score": 12}])
    window._export_findings_csv()
    first = output.read_bytes()
    with output.open(encoding="utf-8", newline="") as handle:
        row = next(csv.DictReader(handle))
    assert row["title"] == "'  =1+1"
    assert row["description"] == "'@label"
    assert row["risk_score"] == "12"
    assert window.current_findings[0]["title"] == "  =1+1"

    def fail(*args):
        raise OSError("storage unavailable")

    monkeypatch.setattr(os, "replace", fail)
    window.current_findings[0]["title"] = "changed"
    window._export_findings_csv()
    assert output.read_bytes() == first


def test_damaged_summary_is_reported_without_losing_assessment(window):
    state = StateManager(str(window._assessment_dir()))
    state.add_finding("Retained", "LOW", "FIRM", "Example", "Sample")
    state.save()
    path = window._summary_path()
    path.write_text('{"risk":[]}')
    window.load_results()
    assert path.name in window._read_errors
    assert window.current_findings[0]["title"] == "Retained"
    state.findings["findings"].clear()
    state._dirty = True
    state.save()
    path.write_text('{"risk":{"max_score":99,"critical_high":5}}')
    window.load_results()
    assert window.max_risk_value.text() != "99"
    assert window.critical_high_value.text() == "0"


def test_manager_rejects_swapped_committed_identity(tmp_path):
    store = AssessmentStore(tmp_path, "studio.test")
    first, second = store.create(), store.create()
    commit = Path("state/snapshot.json")
    (first.directory / commit).write_bytes((second.directory / commit).read_bytes())
    with pytest.raises(ValueError):
        StateManager(str(first.directory))
