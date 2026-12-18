"""Saved review counts, isolation and privacy. All records are local fixtures."""
import json
import os
from pathlib import Path
import sys

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from PySide6.QtWidgets import QApplication, QFileDialog
from core.assessments import AssessmentStore
from gui.review import ReviewDialog, ReviewTotals, summary_markdown
from state.manager import StateManager


def saved_review(store):
    entry = store.create()
    state = StateManager(str(entry.directory))
    for index in range(4):
        state.add_finding(f"Private title {index}", "LOW", "FIRM", "Test", "Private detail")
    rows = state.findings["findings"]
    rows[0]["triage"] = {"verdict": "false_positive"}
    rows[1]["triage"] = {"verdict": "false_positive"}
    state.save()
    decisions = {
        rows[0]["id"]: {"verdict": "true_positive", "note": "Private note"},
        rows[2]["id"]: {"verdict": "out_of_scope"},
        "not-in-snapshot": {"verdict": "true_positive"},
    }
    (entry.directory / "studio.test_triage.json").write_text(json.dumps(decisions))
    return entry


def test_review_counts_and_export_privacy(tmp_path):
    store = AssessmentStore(tmp_path, "studio.test")
    entry = saved_review(store)
    totals = ReviewTotals.load(store, entry.id)
    assert totals.counts() == (4, 3, 1, 1, 1, 1)
    empty = ReviewTotals.load(store, store.create().id)
    assert empty.counts() == (0,) * 6
    text = summary_markdown(totals, empty)
    assert "| Reviewed | 0 | 3 | +3 |" in text
    assert "| Recorded findings | 4 | 0 | -4 |" in summary_markdown(empty, totals)
    assert "does not establish" in text
    assert "Baseline" not in summary_markdown(totals)
    for private in ("studio.test", "Private", entry.id, "FINDING-", str(tmp_path)):
        assert private not in text
    with pytest.raises(ValueError):
        ReviewTotals.load(AssessmentStore(tmp_path, "studio.test:9090"), entry.id)


@pytest.mark.parametrize("bad", ["{", "[]", '{"FINDING-0001": "broken"}'])
def test_review_corrupt_triage_is_not_an_empty_review(tmp_path, bad):
    store = AssessmentStore(tmp_path, "studio.test")
    entry = saved_review(store)
    (entry.directory / "studio.test_triage.json").write_text(bad)
    with pytest.raises(ValueError):
        ReviewTotals.load(store, entry.id)


def test_review_dialog_export_and_baseline_failure(tmp_path, monkeypatch):
    app = QApplication.instance() or QApplication([])
    store = AssessmentStore(tmp_path, "studio.test")
    baseline = store.create()
    entry = saved_review(store)
    choices = [(entry.id, "Current"), (baseline.id, "Earlier")]
    dialog = ReviewDialog(None, store, entry.id, choices)
    assert dialog.baseline.count() == 2
    assert dialog.baseline.findData(entry.id) == -1
    dialog.baseline.setCurrentIndex(1)
    assert dialog.cells[2, 3].text() == "+3"
    path = tmp_path / "summary.md"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *args: (str(path), ""))
    dialog.save_button.click()
    assert path.read_text() == dialog.markdown
    snapshot = Path("state/snapshot.json")
    (baseline.directory / snapshot).write_bytes((entry.directory / snapshot).read_bytes())
    dialog.refresh()
    assert not dialog.markdown
    assert not dialog.copy_button.isEnabled()
    assert not dialog.save_button.isEnabled()
    assert dialog.panel.isHidden()
    dialog.baseline.setCurrentIndex(0)
    assert dialog.copy_button.isEnabled()
    assert "Baseline" not in dialog.markdown
    dialog.close()
    app.processEvents()
