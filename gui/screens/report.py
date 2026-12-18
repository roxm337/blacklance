"""Report, attack plan and submission actions.

Mixin for gui.app.MainWindow; see that class for composition.
"""
from __future__ import annotations

from bisect import bisect_right

from PySide6.QtCore import QPoint, QSignalBlocker
from PySide6.QtGui import QTextCharFormat, QTextCursor, QTextDocument
from PySide6.QtWidgets import QListWidget, QListWidgetItem

from gui.workspace import page_search, view_switch
from gui._shared import *  # noqa: F401,F403


class ReportScreenMixin:

    def _build_report_screen(self) -> QWidget:
        """Screen 4: report preview, markdown, attack plan, summary JSON."""
        page = QWidget()
        page.setObjectName("screenReport")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        toolbar = QHBoxLayout()
        toolbar.setSpacing(8)
        self.outline_button = view_switch("outline", "Outline", "Navigate report headings")
        self.outline_button.setChecked(True)
        toolbar.addWidget(self.outline_button)
        self.report_search = page_search(page, "Find in this document")
        self.report_search.returnPressed.connect(self._find_in_report)
        self.report_search.textChanged.connect(self._restart_report_search)
        toolbar.addWidget(self.report_search, 1)
        self.search_feedback = QLabel()
        self.search_feedback.setObjectName("opsSecondary")
        toolbar.addWidget(self.search_feedback)
        self.report_find_buttons = []
        for label, backwards in (("Previous", True), ("Next", False)):
            button = QPushButton(label)
            button.clicked.connect(lambda checked=False, back=backwards: self._find_in_report(back))
            toolbar.addWidget(button)
            self.report_find_buttons.append(button)
        self.report_wrap = view_switch("compact", "Wrap", "Wrap long lines in source documents")
        self.report_wrap.toggled.connect(self._wrap_report_source)
        toolbar.addWidget(self.report_wrap)
        layout.addLayout(toolbar)

        tabs = QTabWidget()
        self.report_tabs = tabs
        tabs.setObjectName("screenTabs")
        tabs.setDocumentMode(True)
        tabs.tabBar().setUsesScrollButtons(True)
        tabs.tabBar().setElideMode(Qt.ElideRight)
        tabs.tabBar().setDrawBase(False)
        self.report_preview = QTextEdit()
        self.report_preview.setReadOnly(True)
        self.report_raw = QPlainTextEdit()
        self.report_raw.setReadOnly(True)
        self.report_raw.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.report_raw.setFont(code_font(12))
        self.attack_plan_preview = QTextEdit()
        self.attack_plan_preview.setReadOnly(True)
        self.summary_json = QPlainTextEdit()
        self.summary_json.setReadOnly(True)
        self.summary_json.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.summary_json.setFont(code_font(12))
        tabs.addTab(self.report_preview, "Rendered")
        tabs.addTab(self.report_raw, "Markdown")
        tabs.addTab(self.attack_plan_preview, "Attack Plan")
        tabs.addTab(self.summary_json, "Summary JSON")
        for editor in (self.report_preview, self.attack_plan_preview):
            editor.document().setDocumentMargin(24)
            editor.setPlaceholderText("No document loaded")
        reader = QSplitter(Qt.Horizontal)
        reader.setObjectName("recordSplit")
        reader.setChildrenCollapsible(False)
        self.outline_panel = QFrame()
        self.outline_panel.setObjectName("outlinePanel")
        self.outline_panel.setMinimumWidth(155)
        self.outline_panel.setMaximumWidth(355)
        column = QVBoxLayout(self.outline_panel)
        column.setContentsMargins(8, 12, 8, 8)
        self.outline_heading = QLabel("Contents")
        self.outline_heading.setObjectName("outlineTitle")
        column.addWidget(self.outline_heading)
        self._heading_positions = []
        self.report_outline = QListWidget()
        self.report_outline.setObjectName("reportOutline")
        self.report_outline.setAccessibleName("Report headings")
        self.report_outline.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.report_outline.setTextElideMode(Qt.ElideRight)
        self.report_outline.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
        column.addWidget(self.report_outline, 1)
        self.report_outline.currentItemChanged.connect(self._go_to_heading)
        self.outline_button.toggled.connect(self._show_outline)
        reader.addWidget(self.outline_panel)
        reader.addWidget(tabs)
        reader.setStretchFactor(1, 1)
        reader.setSizes([230, 820])
        layout.addWidget(reader, 1)
        self.reading_progress = QProgressBar()
        self.reading_progress.setObjectName("readingProgress")
        self.reading_progress.setAccessibleName("Document scroll position")
        self.reading_progress.setTextVisible(False)
        self.reading_progress.setFixedHeight(3)
        layout.addWidget(self.reading_progress)
        for index in range(tabs.count()):
            scrollbar = tabs.widget(index).verticalScrollBar()
            scrollbar.valueChanged.connect(self._reading_position)
            scrollbar.rangeChanged.connect(self._reading_position)
        footer = QHBoxLayout()
        self.report_path_label = QLabel("No report loaded")
        self.attack_plan_path_label = QLabel("No plan loaded")
        for path_label in (self.report_path_label, self.attack_plan_path_label):
            path_label.setTextFormat(Qt.PlainText)
            path_label.setObjectName("opsSecondary")
            path_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
            path_label.setMinimumWidth(0)
            footer.addWidget(path_label, 1)
        self.open_report_action = QPushButton("Open report")
        self.open_report_action.clicked.connect(self.open_report)
        self.copy_report_action = QPushButton("Copy report path")
        self.copy_report_action.clicked.connect(self._copy_report_path)
        self.reading_label = QLabel()
        self.reading_label.setObjectName("recordCount")
        footer.addStretch()
        footer.addWidget(self.reading_label)
        footer.addWidget(self.copy_report_action)
        footer.addWidget(self.open_report_action)
        layout.addLayout(footer)
        tabs.currentChanged.connect(self._sync_report_footer)
        self._sync_report_footer()
        return page

    def _render_report(self, markdown):
        self._clear_outline()
        self.report_preview.setMarkdown(markdown)
        self.report_raw.setPlainText(markdown)
        document = self.report_preview.document()
        block = document.begin()
        while block.isValid():
            formatting = block.blockFormat()
            if formatting.headingLevel():
                level = formatting.headingLevel()
                formatting.setTopMargin(22 if block.position() else 0)
                formatting.setBottomMargin(9)
                cursor = QTextCursor(block)
                cursor.setBlockFormat(formatting)
                cursor.select(QTextCursor.BlockUnderCursor)
                style = QTextCharFormat()
                style.setForeground(QColor("#ebf5fc" if level == 1 else "#83dece"))
                cursor.mergeCharFormat(style)
                title = block.text().strip()
                if title:
                    item = QListWidgetItem("  " * min(level - 1, 3) + title)
                    item.setData(Qt.UserRole, block.position())
                    item.setToolTip(title)
                    if level == 1:
                        item.setForeground(QColor("#86e6d4"))
                    self.report_outline.addItem(item)
                    self._heading_positions.append(block.position())
            block = block.next()
        self.report_preview.moveCursor(QTextCursor.Start)
        self.report_preview.verticalScrollBar().setValue(0)
        self._sync_report_footer()

    def _clear_outline(self):
        self._heading_positions.clear()
        self.report_outline.clear()

    def _go_to_heading(self, item):
        if item is None:
            return
        cursor = self.report_preview.textCursor()
        cursor.setPosition(item.data(Qt.UserRole))
        self.report_preview.setTextCursor(cursor)
        rect = self.report_preview.cursorRect(cursor)
        scroll = self.report_preview.verticalScrollBar()
        scroll.setValue(scroll.value() + rect.top() - 22)
        with QSignalBlocker(self.report_outline):
            self.report_outline.setCurrentItem(item)

    def _show_outline(self):
        available = (self.report_tabs.currentWidget() is self.report_preview
                     and self.report_outline.count() > 0)
        self.outline_button.setVisible(available)
        self.outline_panel.setVisible(available and self.outline_button.isChecked())
        self.outline_heading.setText(f"Contents   ·   {self.report_outline.count()}")

    def _wrap_report_source(self, checked):
        mode = QPlainTextEdit.WidgetWidth if checked else QPlainTextEdit.NoWrap
        for editor in (self.report_raw, self.summary_json):
            editor.setLineWrapMode(mode)

    def _reading_position(self):
        editor = self.report_tabs.currentWidget()
        scroll = editor.verticalScrollBar()
        limit = scroll.maximum()
        self.reading_progress.setRange(0, max(1, limit))
        self.reading_progress.setValue(scroll.value())
        self.reading_progress.setVisible(limit > 0)
        self.reading_label.setText(f"{scroll.value() / limit:.0%}" if limit else "")
        if editor is self.report_preview and self._heading_positions:
            position = editor.cursorForPosition(QPoint(0, 30)).position()
            index = max(0, bisect_right(self._heading_positions, position) - 1)
            with QSignalBlocker(self.report_outline):
                self.report_outline.setCurrentRow(index)

    def _sync_report_footer(self):
        editor = self.report_tabs.currentWidget()
        self._show_outline()
        self._reading_position()
        self.report_wrap.setVisible(editor in (self.report_raw, self.summary_json))
        is_report = editor in (self.report_raw, self.report_preview)
        self.report_path_label.setVisible(is_report)
        self.attack_plan_path_label.setVisible(editor is self.attack_plan_preview)
        for button in (self.open_report_action, self.copy_report_action):
            button.setVisible(is_report)
            button.setEnabled(bool(self.report_path_label.toolTip()))
        self._restart_report_search()

    def _restart_report_search(self):
        editor = self.report_tabs.currentWidget()
        self.search_feedback.clear()
        for button in self.report_find_buttons:
            button.setEnabled(bool(self.report_search.text()))
        cursor = editor.textCursor()
        if cursor.hasSelection():
            cursor.clearSelection()
            editor.setTextCursor(cursor)
        if self.report_search.text():
            editor.moveCursor(QTextCursor.Start)
            self._find_in_report()

    def _find_in_report(self, backwards=False):
        query = self.report_search.text()
        if not query:
            return
        editor = self.report_tabs.currentWidget()
        flags = QTextDocument.FindBackward if backwards else QTextDocument.FindFlags()
        self.search_feedback.clear()
        if editor.find(query, flags):
            return
        start = editor.document().characterCount() - 1 if backwards else 0
        match = editor.document().find(query, start, flags)
        if match.isNull():
            self.search_feedback.setText("No matches")
        else:
            editor.setTextCursor(match)
            self.search_feedback.setText("Wrapped")

    def generate_report(self):
        self.run_module_action("reporting", report_run=True)

    def generate_submissions(self):
        self.run_module_action("bounty_submission")

    def open_report(self):
        path = self._report_path()
        if not path.exists():
            QMessageBox.information(self, "Report Missing", "No report exists for this target yet.")
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(path)))

    def _copy_report_path(self):
        """Copy the report path so the analyst can attach/paste it elsewhere."""
        path = self._report_path()
        QApplication.clipboard().setText(str(path))
        self.statusBar().showMessage(f"Report path copied: {path}", 4000)

    def _report_path(self) -> Path:
        target = self._target_output_name()
        return self._assessment_dir() / f"{target}_report.md"

    def _load_submissions(self):
        target = self._target_output_name()
        submission_dir = self._assessment_dir() / "submissions"
        files = sorted(submission_dir.glob("*.md")) if submission_dir.exists() else []
        # INDEX.md is an operator bookkeeping file, not a submission.
        files = [p for p in files if p.name != "INDEX.md"]
        self.submissions_table.setSortingEnabled(False)
        self.submissions_table.setRowCount(len(files))
        for row, path in enumerate(files):
            # Submission files are named <finding_id>_<slug>.md (bounty_submission).
            finding_id = path.name.split("_", 1)[0] if path.name.startswith("FINDING-") else ""
            values = [path.name, finding_id, str(path.stat().st_size), str(path)]
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                if col == 2:
                    item.setData(Qt.UserRole, int(value))
                    item.setData(Qt.DisplayRole, int(value))
                self.submissions_table.setItem(row, col, item)
        self.submissions_table.setSortingEnabled(True)
        self._apply_table_filter(self.submissions_table)

    def _report_spin_clamps(self) -> None:
        notes = getattr(self, "_spin_clamp_notes", []) or []
        self._spin_clamp_notes = []
        self.statusBar().setToolTip("\n".join(notes))
        if notes:
            self.statusBar().showMessage(
                f"{len(notes)} settings exceed the display limits. "
                "Hover here for details and check values before saving.", 8000)

    def _open_submission_cell(self, row: int, _col: int):
        item = self.submissions_table.item(row, 3)
        if item and Path(item.text()).exists():
            QDesktopServices.openUrl(QUrl.fromLocalFile(item.text()))
