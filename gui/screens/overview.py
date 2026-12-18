"""Read-only summary of the current assessment and its local artifacts."""
from __future__ import annotations

from collections import Counter

from PySide6.QtCore import QRectF, Qt, Signal
from PySide6.QtGui import QColor, QLinearGradient, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (
    QFrame, QGridLayout, QHBoxLayout, QLabel, QProgressBar, QPushButton,
    QScrollArea, QSizePolicy, QVBoxLayout, QWidget,
)

from gui.workspace import workspace_icon


class OverviewBanner(QWidget):
    """A decorative contour print, kept clear of the assessment text."""

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        bounds = QRectF(self.rect())
        path = QPainterPath()
        path.addRoundedRect(bounds, 14, 14)
        painter.setClipPath(path)
        backdrop = QLinearGradient(0, 0, self.width(), self.height())
        backdrop.setColorAt(0, QColor("#16212f"))
        backdrop.setColorAt(1, QColor("#103d40"))
        painter.fillPath(path, backdrop)
        painter.translate(self.width(), 0)
        ink = QLinearGradient(-490, 0, 0, 0)
        ink.setColorAt(0, QColor(60, 196, 190, 0))
        ink.setColorAt(1, QColor(92, 236, 203, 155))
        painter.setPen(QPen(ink, 1.1))
        for step in range(40):
            ridge = QPainterPath()
            ridge.moveTo(-520, 190 - step * 3)
            ridge.cubicTo(-285, 210 - step * 5, -305, 20 + step * 2,
                          -172, 58 + step * 3)
            ridge.cubicTo(-36, 102 + step * 3, -108 + step * 4, -5, 24, -35 + step * 4)
            painter.drawPath(ridge)
        painter.end()


class ReviewRing(QWidget):
    def __init__(self):
        super().__init__()
        self.setFixedSize(140, 140)
        self.progress = 0
        self.label = QLabel(self)
        self.label.setObjectName("ringNumber")
        self.label.setAlignment(Qt.AlignCenter)
        self.label.setGeometry(self.rect())

    def set_counts(self, reviewed, total):
        self.progress = reviewed / total if total else 0
        self.label.setText(f"{int(self.progress * 100)}%" if total else "—")
        self.setAccessibleName(f"{reviewed} of {total} findings reviewed")
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        bounds = QRectF(self.rect()).adjusted(8, 8, -8, -8)
        painter.setPen(QPen(QColor("#253444"), 11))
        painter.drawEllipse(bounds)
        if self.progress:
            painter.setPen(QPen(QColor("#66dfc7"), 11, Qt.SolidLine, Qt.RoundCap))
            painter.drawArc(bounds, 90 * 16, -round(360 * 16 * self.progress))
        painter.end()


def caption(text, name):
    label = QLabel(text)
    label.setObjectName(name)
    label.setTextFormat(Qt.PlainText)
    return label


class Overview(QScrollArea):
    navigate = Signal(str)
    SEVERITIES = ("Critical", "High", "Medium", "Low", "Info", "Other")

    def __init__(self):
        super().__init__()
        self.setWidgetResizable(True)
        page = QWidget()
        self.setWidget(page)
        layout = QGridLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)
        layout.setColumnStretch(0, 6)
        layout.setColumnStretch(1, 5)

        banner = OverviewBanner()
        banner.setMinimumHeight(136)
        banner_layout = QVBoxLayout(banner)
        banner_layout.setContentsMargins(26, 18, 26, 18)
        banner_layout.setSpacing(8)
        self.context = caption("", "overviewContext")
        self.context.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.heading = caption("", "overviewTitle")
        self.description = caption("", "overviewDescription")
        self.description.setWordWrap(True)
        banner_layout.addWidget(self.context)
        banner_layout.addWidget(self.heading)
        banner_layout.addWidget(self.description)
        layout.addWidget(banner, 0, 0, 1, 2)

        severity = QFrame()
        severity.setObjectName("overviewPanel")
        rows = QVBoxLayout(severity)
        rows.setContentsMargins(22, 20, 22, 22)
        rows.setSpacing(10)
        rows.addWidget(caption("Findings by severity", "panelTitle"))
        self.bars = {}
        for name in self.SEVERITIES:
            row = QWidget()
            row_layout = QHBoxLayout(row)
            row_layout.setContentsMargins(0, 0, 0, 0)
            row_layout.setSpacing(12)
            label = caption(name, "barLabel")
            label.setFixedWidth(70)
            bar = QProgressBar()
            bar.setObjectName("severityBar")
            bar.setProperty("severity", name)
            bar.setTextVisible(False)
            bar.setFixedHeight(8)
            value = caption("0", "barValue")
            value.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
            value.setMinimumWidth(38)
            row_layout.addWidget(label)
            row_layout.addWidget(bar, 1)
            row_layout.addWidget(value)
            rows.addWidget(row, 1)
            self.bars[name] = row, bar, value
        layout.addWidget(severity, 1, 0)

        review = QFrame()
        review.setObjectName("overviewPanel")
        progress = QVBoxLayout(review)
        progress.setContentsMargins(22, 20, 22, 22)
        progress.setSpacing(12)
        progress.addWidget(caption("Review progress", "panelTitle"))
        self.ring = ReviewRing()
        progress.addWidget(self.ring, 1, Qt.AlignCenter)
        self.reviewed = caption("", "overviewDescription")
        progress.addWidget(self.reviewed, 0, Qt.AlignCenter)
        layout.addWidget(review, 1, 1)

        library = QFrame()
        library.setObjectName("overviewPanel")
        files = QGridLayout(library)
        files.setContentsMargins(22, 18, 22, 18)
        files.setHorizontalSpacing(18)
        files.setVerticalSpacing(10)
        files.addWidget(caption("Assessment records", "panelTitle"), 0, 0, 1, 3)
        self.summary_button = QPushButton("Review summary")
        self.summary_button.setObjectName("overviewLink")
        self.summary_button.setEnabled(False)
        files.addWidget(self.summary_button, 0, 3)
        self.records = {}
        self.links = {}
        for row, (key, label, action) in enumerate((
            ("triage", "Findings", "Review findings"),
            ("data", "Evidence", "View evidence"),
            ("report", "Report", "View report"),
        ), start=1):
            link = QPushButton(action)
            self.links[key] = link
            link.setCursor(Qt.PointingHandCursor)
            link.setObjectName("overviewLink")
            link.clicked.connect(lambda checked=False, name=key: self.navigate.emit(name))
            icon = caption("", "recordIcon")
            icon.setPixmap(workspace_icon(key).pixmap(18, 18))
            self.records[key] = caption("", "overviewDescription")
            files.addWidget(icon, row, 0)
            files.addWidget(caption(label, "barLabel"), row, 1)
            files.addWidget(self.records[key], row, 2)
            files.addWidget(link, row, 3)
        files.setColumnMinimumWidth(1, 104)
        files.setColumnStretch(2, 1)
        layout.addWidget(library, 2, 0, 1, 2)
        layout.setRowStretch(1, 1)

    def refresh(self, context, findings, pending, evidence_count, has_report, errors):
        total = len(findings)
        self.context.setText(context or "Local workspace")
        self.context.setToolTip(context)
        self.heading.setText(f"{total:,} finding" + ("" if total == 1 else "s"))
        if errors:
            message = "Some records could not be read. Showing the last available data."
        elif not context and not total:
            self.heading.setText("Review an assessment")
            message = "Select a saved assessment in Run to see its findings, evidence and report."
        elif not total:
            message = "No findings are recorded for this assessment."
        elif pending:
            message = f"{pending:,} awaiting a verdict"
        else:
            message = "Every finding has a review verdict."
        self.description.setText(message)
        counts = Counter(str(item.get("severity", "")).title() for item in findings)
        counts["Other"] = total - sum(counts[name] for name in self.SEVERITIES[:-1])
        for name, (row, bar, value) in self.bars.items():
            count = counts[name]
            if name == "Other":
                row.setVisible(bool(count))
            value.setText(f"{count:,}")
            bar.setRange(0, max(total, 1))
            bar.setValue(count)
            bar.setAccessibleName(f"{name} severity, {count} of {total}")
        self.ring.set_counts(total - pending, total)
        self.reviewed.setText(f"{total - pending:,} of {total:,} reviewed" if total else "No findings to review")
        self.records["triage"].setText(f"{total:,} recorded" if total else "No findings")
        self.set_evidence_count(evidence_count)
        self.records["report"].setText("Available" if has_report else "No saved report")

    def set_evidence_count(self, count):
        noun = "item" if count == 1 else "items"
        self.records["data"].setText(f"{count:,} saved {noun}")
