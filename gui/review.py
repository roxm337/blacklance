"""Local, counts-only summaries of saved review decisions."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import json
from pathlib import Path
from urllib.parse import urlsplit

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication, QComboBox, QDialog, QFileDialog, QFrame, QGridLayout,
    QHBoxLayout, QLabel, QProgressBar, QPushButton, QSizePolicy, QVBoxLayout,
)

from core.assessments import AssessmentStore
from core.persistence import atomic_json, atomic_text, file_lock


VERDICTS = ("true_positive", "false_positive", "out_of_scope")
METRICS = ("Recorded findings", "Reviewed", "Awaiting review",
           "True positive", "False positive", "Out of scope")
NOTICE = ("Counts reflect recorded review decisions. A lower count alone does not "
          "establish that an issue was fixed.")


def review_verdict(finding, triage):
    """Match the overview's local verdict precedence, including embedded reviews."""
    entry = triage.get(str(finding.get("id", "")))
    embedded = finding.get("triage")
    local = entry.get("verdict") if isinstance(entry, dict) else None
    return local or (embedded.get("verdict") if isinstance(embedded, dict) else None)


def read_decisions(path: Path) -> dict:
    """Missing is an empty review. A damaged record must never be overwritten."""
    if path.is_symlink():
        raise ValueError("Invalid review location")
    try:
        records = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    if not isinstance(records, dict):
        raise ValueError("Unreadable review data")
    for entry in records.values():
        if (not isinstance(entry, dict)
                or entry.get("verdict", "") not in (*VERDICTS, "", "untriaged")
                or not isinstance(entry.get("note", ""), str)):
            raise ValueError("Invalid review decision")
    return records


def save_decisions(path: Path, previous: dict, field: str, changes: dict) -> dict:
    """Merge independent edits under one lock and commit the whole selection once."""
    with file_lock(path.with_suffix(".lock"), blocking=False):
        latest = read_decisions(path)
        for key, value in changes.items():
            record = latest.setdefault(key, {})
            if record.get(field) != previous.get(key, {}).get(field):
                raise ValueError("This decision changed in another window. Reload before editing.")
            if value:
                record[field] = value
            else:
                record.pop(field, None)
                if not record:
                    del latest[key]
        atomic_json(path, latest)
        return latest


@dataclass(frozen=True)
class ReviewTotals:
    total: int
    true_positive: int
    false_positive: int
    out_of_scope: int

    @property
    def reviewed(self):
        return self.true_positive + self.false_positive + self.out_of_scope

    def counts(self):
        return (self.total, self.reviewed, self.total - self.reviewed,
                self.true_positive, self.false_positive, self.out_of_scope)

    @classmethod
    def load(cls, store: AssessmentStore, identifier: str):
        assessment, snapshot = store.open_snapshot(identifier)
        host = urlsplit(store.origin).hostname
        path = assessment.directory / f"{host}_triage.json"
        triage = read_decisions(path)
        findings = snapshot["findings"]["findings"]
        counts = Counter()
        seen = set()
        for finding in findings:
            key = str(finding.get("id") or "")
            if not key or key in seen:
                raise ValueError("Ambiguous review records")
            seen.add(key)
            verdict = review_verdict(finding, triage)
            if verdict in VERDICTS:
                counts[verdict] += 1
            elif verdict not in (None, "", "untriaged"):
                raise ValueError("Unknown review decision")
        return cls(len(findings), *(counts[name] for name in VERDICTS))


def summary_rows(current, baseline):
    previous = baseline.counts() if baseline else ()
    for index, (label, count) in enumerate(zip(METRICS, current.counts())):
        if previous:
            change = count - previous[index]
            yield label, str(previous[index]), str(count), f"{change:+d}" if change else "0"
        else:
            yield label, str(count)


def summary_headers(baseline):
    return ("Review status", "Baseline", "Current", "Change") if baseline else ("Review status", "Current")


def summary_markdown(current, baseline=None):
    """Only aggregate integers and fixed strings are eligible for export."""
    headers = summary_headers(baseline)
    rows = [headers, ("---",) + ("---:",) * (len(headers) - 1),
            *summary_rows(current, baseline)]
    table = "\n".join("| " + " | ".join(row) + " |" for row in rows)
    return f"# Review summary\n\n{table}\n\n{NOTICE}\n"


class ReviewDialog(QDialog):
    def __init__(self, parent, store, current_id, choices):
        super().__init__(parent)
        self.store = store
        self.current_id = current_id
        self.markdown = ""
        self.setWindowTitle("Review summary")
        self.setObjectName("reviewDialog")
        self.resize(670, 550)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 22)
        layout.setSpacing(14)
        heading = QLabel("Saved review summary")
        heading.setObjectName("panelTitle")
        layout.addWidget(heading)
        self.current_label = QLabel()
        self.current_label.setTextFormat(Qt.PlainText)
        self.current_label.setObjectName("overviewDescription")
        layout.addWidget(self.current_label)
        pick = QHBoxLayout()
        label = QLabel("Compare with")
        self.baseline = QComboBox()
        self.baseline.setAccessibleName(label.text())
        self.baseline.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
        self.baseline.addItem("Current assessment only", None)
        for identifier, name in choices:
            if identifier == current_id:
                self.current_label.setText("Current   ·   " + name)
            elif identifier:
                self.baseline.addItem(name, identifier)
        self.baseline.setEnabled(self.baseline.count() > 1)
        if self.baseline.count() == 1:
            self.baseline.setToolTip("There are no other saved assessments for this service.")
        pick.addWidget(label)
        pick.addWidget(self.baseline, 1)
        reload_button = QPushButton("Refresh")
        reload_button.clicked.connect(self.refresh)
        pick.addWidget(reload_button)
        layout.addLayout(pick)

        self.panel = QFrame()
        self.panel.setObjectName("overviewPanel")
        grid = QGridLayout(self.panel)
        grid.setContentsMargins(18, 16, 18, 16)
        grid.setVerticalSpacing(12)
        grid.setColumnStretch(0, 2)
        self.cells = {}
        for row in range(len(METRICS) + 1):
            for col in range(4):
                cell = QLabel()
                cell.setObjectName("reviewColumn" if not row else "barLabel")
                if col:
                    cell.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
                    grid.setColumnStretch(col, 1)
                self.cells[row, col] = cell
                grid.addWidget(cell, row, col)
        self.progress = QProgressBar()
        self.progress.setObjectName("reviewCompletion")
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(7)
        self.completion = QLabel()
        self.completion.setObjectName("reviewColumn")
        grid.addWidget(self.completion, len(METRICS) + 1, 0)
        grid.addWidget(self.progress, len(METRICS) + 1, 1, 1, 3)
        layout.addWidget(self.panel, 1)
        self.note = QLabel()
        self.note.setWordWrap(True)
        self.note.setObjectName("overviewDescription")
        layout.addWidget(self.note)
        self.feedback = QLabel()
        self.feedback.setObjectName("opsSecondary")
        self.feedback.setWordWrap(True)
        layout.addWidget(self.feedback)
        buttons = QHBoxLayout()
        self.copy_button = QPushButton("Copy summary")
        self.copy_button.clicked.connect(self.copy_summary)
        self.save_button = QPushButton("Save Markdown")
        self.save_button.setObjectName("btnPrimary")
        self.save_button.clicked.connect(self.save_summary)
        close = QPushButton("Close")
        close.clicked.connect(self.reject)
        buttons.addWidget(close)
        buttons.addStretch()
        buttons.addWidget(self.copy_button)
        buttons.addWidget(self.save_button)
        layout.addLayout(buttons)
        self.baseline.currentIndexChanged.connect(self.refresh)
        self.refresh()

    def refresh(self):
        self.markdown = ""
        self.panel.hide()
        self.copy_button.setEnabled(False)
        self.save_button.setEnabled(False)
        self.feedback.clear()
        try:
            current = ReviewTotals.load(self.store, self.current_id)
            other = self.baseline.currentData()
            baseline = ReviewTotals.load(self.store, other) if other else None
        except (OSError, ValueError):
            self.note.setText("A selected assessment or its review records could not be read. "
                              "Choose another baseline or refresh after the records are restored.")
            return
        rows = [summary_headers(baseline), *summary_rows(current, baseline)]
        for (row, col), cell in self.cells.items():
            values = rows[row]
            cell.setVisible(col < len(values))
            cell.setText(values[col] if col < len(values) else "")
        self.progress.setRange(0, max(current.total, 1))
        self.progress.setValue(current.reviewed)
        self.progress.setAccessibleName(f"{current.reviewed} of {current.total} reviewed")
        self.progress.setVisible(bool(current.total))
        self.completion.setText(
            f"Current review   {current.reviewed / current.total:.0%}"
            if current.total else "No findings to review"
        )
        self.panel.show()
        self.note.setText(NOTICE)
        self.feedback.setText("Exports include counts only. Names, IDs, evidence and notes stay local.")
        self.markdown = summary_markdown(current, baseline)
        self.copy_button.setEnabled(True)
        self.save_button.setEnabled(True)

    def copy_summary(self):
        if self.markdown:
            QApplication.clipboard().setText(self.markdown)
            self.feedback.setText("Summary copied as Markdown.")

    def save_summary(self):
        if not self.markdown:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save review summary", "review-summary.md", "Markdown (*.md)"
        )
        if not path:
            return
        try:
            atomic_text(Path(path), self.markdown)
        except OSError:
            self.feedback.setText("Could not save the summary. Try another location.")
        else:
            self.feedback.setText("Review summary saved.")
