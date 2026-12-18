"""Tests for GUI enhancement work: filters, scope, chips, menus, guards."""

import csv
import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QTWEBENGINE_DISABLE_SANDBOX", "1")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from PySide6.QtCore import QFile, QSettings, Qt
from PySide6.QtWidgets import QApplication, QMessageBox, QPlainTextEdit

from gui.app import MainWindow
from modules import get_all_module_ids


def _window(tmp_path=None):
    """Fresh window; with tmp_path, fully isolated from the operator's
    real reports/ dir, restored target and QSettings."""
    app = QApplication.instance() or QApplication([])
    window = MainWindow()
    if tmp_path is not None:
        window.output_dir = tmp_path / "reports"
        window.output_input.setText(str(window.output_dir))
        window.target_input.setText("unit.test")
        window._settings = QSettings(
            str(tmp_path / "gui-test.ini"), QSettings.IniFormat
        )
        window._recent_targets = []
        window._triage = {}
    return window, app


def _finding(module_id, severity="HIGH", title="Finding", verdict=None):
    finding = {
        "id": f"F-{module_id}",
        "title": title,
        "severity": severity,
        "confidence": "FIRM",
        "category": "Test",
        "module_id": module_id,
        "description": "desc",
        "verified": False,
    }
    if verdict:
        finding["triage"] = {"verdict": verdict}
    return finding


def test_module_filter_search_covers_module_id(tmp_path):
    window, app = _window(tmp_path)
    window._load_findings([
        _finding("nmap_discovery", title="open port"),
        _finding("cors_misconfig", title="open header"),
    ])
    window.finding_search.setText("nmap_discovery")
    assert [f["id"] for f in window._filtered_findings] == ["F-nmap_discovery"]
    window.close()
    app.processEvents()


def test_severity_chips_counts_and_click_toggle(tmp_path):
    window, app = _window(tmp_path)
    window._load_findings([
        _finding("a", severity="HIGH"),
        _finding("b", severity="HIGH"),
        _finding("c", severity="CRITICAL"),
        _finding("d", severity="INFO"),
    ])
    assert window._severity_chips["HIGH"].text() == "HIGH 2"
    assert window._severity_chips["CRITICAL"].text() == "CRITICAL 1"
    assert window._severity_chips["LOW"].text() == "LOW 0"
    assert window._severity_chips["LOW"].property("dim") is True

    window._severity_chips["HIGH"].mousePressEvent(None)
    assert window.finding_severity_combo.currentText() == "HIGH"
    assert len(window._filtered_findings) == 2
    # Clicking the active severity clears back to all.
    window._severity_chips["HIGH"].mousePressEvent(None)
    assert window.finding_severity_combo.currentText() == "All severities"
    assert len(window._filtered_findings) == 4
    window.close()
    app.processEvents()


def test_single_module_run_scope_and_report_flag(tmp_path, monkeypatch):
    window, app = _window(tmp_path)
    captured = {}

    def fake_start(args, report_run=False):
        captured["args"] = args
        captured["report_run"] = report_run

    monkeypatch.setattr(window, "_start_process", fake_start)
    monkeypatch.setattr(window, "_confirm_engagement", lambda: True)
    monkeypatch.setattr(QMessageBox, "warning", staticmethod(lambda *a, **k: None))

    # Single module: scope is 1.
    window.target_input.setText("example.com")
    window.mode_combo.setCurrentText("Single module")
    module_id = get_all_module_ids()[0]
    window.module_combo.setCurrentText(
        window.module_combo.itemText(window.module_combo.findData(module_id))
    )
    window.start_scan()
    assert window._run_scope_total == 1

    # Auto: scope is the whole registry.
    window.mode_combo.setCurrentText("Auto")
    window.auto_report_check.setChecked(True)
    window.start_scan()
    assert window._run_scope_total == len(get_all_module_ids())
    # Generate-report-after-run now applies to Auto runs too.
    assert window.report_after_process is True
    assert "--module" not in captured["args"]

    window.close()
    app.processEvents()


def test_single_module_mode_empty_combo_aborts(tmp_path, monkeypatch):
    window, app = _window(tmp_path)
    started = []
    monkeypatch.setattr(window, "_start_process", lambda *a, **k: started.append(a))
    monkeypatch.setattr(window, "_confirm_engagement", lambda: True)
    monkeypatch.setattr(QMessageBox, "warning", staticmethod(lambda *a, **k: None))
    window.target_input.setText("example.com")
    window.mode_combo.setCurrentText("Single module")
    window.module_combo.clear()
    window.start_scan()
    assert started == []
    assert window.process is None
    window.close()
    app.processEvents()


def test_recent_targets_dedup_and_cap(tmp_path, monkeypatch):
    window, app = _window(tmp_path)
    monkeypatch.setattr(window, "_start_process", lambda *a, **k: None)
    monkeypatch.setattr(window, "_confirm_engagement", lambda: True)
    monkeypatch.setattr(QMessageBox, "warning", staticmethod(lambda *a, **k: None))
    window.mode_combo.setCurrentText("Auto")
    for i in range(10):
        window.target_input.setText(f"target{i}.com")
        window.start_scan()
    # Dedup: re-running the first target moves it to front, no duplicates.
    window.target_input.setText("target9.com")
    window.start_scan()
    window._record_recent_target("target9.com")
    assert window._recent_targets.count("target9.com") == 1
    assert len(window._recent_targets) == 8
    assert window._recent_targets[0] == "target9.com"
    assert "target9.com" in window._settings.value("recent_targets", "", type=str)
    window.close()
    app.processEvents()


def test_export_findings_csv(tmp_path, monkeypatch):
    window, app = _window(tmp_path)
    window._load_findings([
        _finding("a", severity="HIGH", title="first"),
        _finding("b", severity="LOW", title="second"),
    ])
    out = tmp_path / "findings.csv"
    monkeypatch.setattr(
        "gui.app.QFileDialog.getSaveFileName",
        staticmethod(lambda *a, **k: (str(out), "CSV Files (*.csv)")),
    )
    monkeypatch.setattr(QMessageBox, "information", staticmethod(lambda *a, **k: None))
    window._export_findings_csv()
    with open(out, newline="", encoding="utf-8") as handle:
        rows = list(csv.reader(handle))
    assert rows[0][:4] == ["id", "title", "severity", "risk_score"]
    assert len(rows) == 3
    assert rows[1][1] == "first"
    window.close()
    app.processEvents()


def test_settings_navigation_restores_tab_and_excludes_secrets(tmp_path):
    window, app = _window(tmp_path)
    tabs = window.settings_tabs
    tabs.setCurrentIndex(1)
    window.llm_api_key_input.setText("sample-never-index")
    window.settings_search.setText("sample-never-index")
    assert window.settings_content.currentWidget() is window.settings_empty
    window.settings_empty.reset.click()
    assert tabs.currentIndex() == 1
    window.settings_search.setText("provider")
    assert tabs.currentIndex() == 0
    assert window.settings_content.currentWidget() is tabs
    window.settings_search.setText("raw yaml")
    assert tabs.currentWidget().isAncestorOf(window.raw_config_editor)
    window.settings_search.clear()
    assert tabs.currentIndex() == 1
    assert window.llm_api_key_input.text() == "sample-never-index"
    assert all(QFile.exists(f"blui:{name}.svg") for name in ("up", "down"))
    window.close()
    app.processEvents()


def test_record_view_tracks_filtered_selection_and_empty_state(tmp_path):
    window, app = _window(tmp_path)
    table = window.assets_table
    view = window.record_views[table]
    search, count, _ = window._table_filters[table]
    window._load_assets([])
    assert view.currentWidget() is view.empty
    assert view.empty.reset.isHidden()
    window._load_assets([
        {"type": "Draft", "value": "<b>Notes</b> & references"},
        {"type": "Print", "value": "Cover"},
    ])
    table.sortItems(0, Qt.AscendingOrder)
    table.selectRow(0)
    view.details.click()
    assert "<b>Notes</b> & references" in view.inspector.toPlainText()
    height = table.rowHeight(0)
    view.compact.click()
    assert table.rowHeight(0) < height
    search.setText("cover")
    assert count.text() == "1 of 2"
    assert view.meter.value() == 1 and view.meter.maximum() == 2
    assert "Notes" not in view.inspector.toPlainText()
    search.setText("not in this table")
    assert view.currentWidget() is view.empty
    assert not view.empty.reset.isHidden()
    view.empty.reset.click()
    assert view.currentWidget() is view.body
    assert search.text() == ""
    assert count.text() == "2 of 2"
    window.close()
    app.processEvents()


def test_report_reader_outline_wrap_and_reload(tmp_path):
    window, app = _window(tmp_path)
    window.resize(1100, 720)
    window.show()
    window._render_report("# Studio 🖌\n\n" + "A paragraph.\n\n" * 40 +
                          "## Prints\n\n" + "Another paragraph.\n\n" * 40)
    window.show_screen(window._screen_index("report"))
    app.processEvents()
    outline = window.report_outline
    assert outline.count() == 2
    assert window.report_preview.verticalScrollBar().value() == 0
    outline.setCurrentRow(1)
    assert window.report_preview.textCursor().block().text() == "Prints"
    assert window.reading_progress.value() > 0
    window.outline_button.click()
    assert window.outline_panel.isHidden()
    window.report_tabs.setCurrentWidget(window.report_raw)
    assert window.outline_button.isHidden()
    window.report_wrap.click()
    for source in (window.report_raw, window.summary_json):
        assert source.lineWrapMode() == QPlainTextEdit.WidgetWidth
    window.report_tabs.setCurrentWidget(window.report_preview)
    window._render_report("Short note without headings.")
    assert outline.count() == 0
    assert window.outline_button.isHidden()
    window.close()
    app.processEvents()


def test_settings_filter_hides_non_matching_groups(tmp_path):
    window, app = _window(tmp_path)
    tabs = window.settings_tabs
    # A query matching nothing collapses every tab except... none match.
    window._apply_settings_filter(tabs, "nonexistent-section-xyz")
    assert any(not tabs.isTabVisible(i) for i in range(tabs.count()))
    # A query matching a known section keeps its tab visible.
    window._apply_settings_filter(tabs, "provider")
    assert tabs.isTabVisible(0), "LLM Provider group lives on tab 0"
    # Empty query restores everything.
    window._apply_settings_filter(tabs, "")
    assert all(tabs.isTabVisible(i) for i in range(tabs.count()))
    window.close()
    app.processEvents()


def test_window_title_reflects_target_and_state(tmp_path):
    window, app = _window(tmp_path)
    window.target_input.setText("example.com")
    window._set_status("busy", "Running · 3/40 · 00:12")
    title = window.windowTitle()
    assert "example.com" in title
    assert "Running" in title
    window._set_status("error", "orchestrator exited 1")
    assert "Error" in window.windowTitle()
    window.close()
    app.processEvents()


def test_nav_badge_tracks_untriaged_findings(tmp_path):
    window, app = _window(tmp_path)
    window._load_findings([
        _finding("a"),
        _finding("b"),
        _finding("c", verdict="true_positive"),
    ])
    badge = window.nav_badges[1]
    assert badge.text() == "2"
    assert not badge.isHidden()
    # Triaging the remaining two hides the badge.
    for f in window.current_findings:
        window._set_finding_verdict(f, "true_positive", refilter=True)
    assert badge.text() == ""
    window.close()
    app.processEvents()


def test_gui_graph_panels_filter_reset_and_cached_fit(tmp_path, monkeypatch):
    window, app = _window(tmp_path)
    window.current_assets = {"nodes": [], "edges": []}
    window.refresh_graph()
    canvas = window.graph_view
    assert canvas.placeholder.title.text() == "No graph data"
    assert not window.fit_graph_button.isEnabled()
    assert window.graph_filters.isHidden()
    assert window.graph_splitter.widget(1).isHidden()
    window.graph_filters_button.click()
    window.graph_brief_button.click()
    assert not window.graph_filters.isHidden()
    assert not window.graph_splitter.widget(1).isHidden()

    renders = []
    monkeypatch.setattr(canvas, "setHtml", lambda document, url: renders.append(document))
    window.current_assets = {
        "nodes": [{"key": "studio:1", "type": "studio", "value": "Editorial", "attrs": {}}],
        "edges": [],
    }
    window.refresh_graph()
    assert window.graph_summary.text().split() == "1 entity 0 relations 1 component".split()
    assert window.fit_graph_button.isEnabled()
    window.fit_graph_button.click()
    window.graph_labels_check.click()
    window.graph_edges_check.click()
    assert canvas._layers == {"labels": False, "relations": False}
    window.refresh_graph()
    assert len(renders) == 1

    window.graph_type_filter.setCurrentIndex(1)
    assert window.graph_filters_button.text() == "Filters (1)"
    window.graph_search.setText("unmatched")
    window.refresh_graph()
    assert canvas.placeholder.title.text() == "No matching entities"
    assert not window.fit_graph_button.isEnabled()
    window._reset_graph_filters()
    assert not window._graph_filter_timer.isActive()
    assert window.graph_search.text() == ""
    assert window.graph_filters_button.text() == "Filters"
    assert window.fit_graph_button.isEnabled()
    window.close()
    app.processEvents()


def test_saved_review_overview_and_compact_navigation(tmp_path):
    window, app = _window(tmp_path)
    window.load_results()
    window.show_screen(window._screen_index("overview"))
    window.resize(1100, 720)
    window.show()
    app.processEvents()
    assert window._sidebar_compact
    assert window.graph_view._browser is None
    overview = window.overview
    assert overview.ring.label.text() == "—"
    window._load_findings([_finding("one"), _finding("two", severity="unknown")])
    assert overview.bars["High"][1].value() == 1
    assert overview.bars["Other"][1].value() == 1
    assert overview.ring.label.text() == "0%"
    overview.links["triage"].click()
    window._set_finding_verdict(window.current_findings[0], "false_positive")
    window.finding_search.setText("no matches")
    window.show_screen(window._screen_index("overview"))
    assert overview.ring.label.text() == "50%"
    assert overview.reviewed.text() == "1 of 2 reviewed"
    overview.links["data"].click()
    assert window.data_tabs.currentWidget() is window.evidence_page
    window.sidebar_toggle.click()
    assert not window._sidebar_compact
    window.close()
    app.processEvents()


def test_report_search_wraps_in_current_document(tmp_path):
    window, app = _window(tmp_path)
    window.show_screen(window._screen_index("report"))
    window._render_report("# Summary\n\nRecord one and record two")
    window.report_search.setText("record")
    editor = window.report_preview
    first = editor.textCursor().position()
    assert editor.textCursor().selectedText() == "Record"
    window._find_in_report()
    assert editor.textCursor().position() > first
    window._find_in_report()
    assert editor.textCursor().position() == first
    window._find_in_report(backwards=True)
    assert editor.textCursor().position() > first
    window.summary_json.setPlainText("{}")
    window.report_tabs.setCurrentWidget(window.summary_json)
    assert window.search_feedback.text() == "No matches"
    window.report_search.clear()
    assert window.search_feedback.text() == ""
    window.close()
    app.processEvents()


def test_review_selection_cannot_move_to_unrelated_filtered_row(tmp_path):
    window, app = _window(tmp_path)
    window._load_findings([_finding("a", title="<b>Literal</b>"), _finding("b", title="Different")])
    window.findings_table.selectRow(0)
    assert "<b>Literal</b>" in window.finding_detail.toPlainText()
    window.finding_search.setText("Different")
    assert window._selected_findings() == []
    assert window._selected_finding() is None
    assert window.finding_detail.toPlainText() == ""
    window._reset_finding_filters()
    assert window.findings_table.rowCount() == 2
    category = next(item for item in window.column_menu.actions() if item.text() == "Category")
    assert window.findings_table.isColumnHidden(6)
    category.trigger()
    assert not window.findings_table.isColumnHidden(6)
    window.close()
    app.processEvents()


def test_close_event_refuses_while_running_without_confirmation(tmp_path, monkeypatch):
    window, app = _window(tmp_path)

    class FakeEvent:
        def __init__(self):
            self.ignore_called = False

        def ignore(self):
            self.ignore_called = True

        def accept(self):
            pass

    class FakeProcess:
        @staticmethod
        def state():
            return 2  # QProcess.Running

    window.process = FakeProcess()
    stopped = []
    monkeypatch.setattr(window, "stop_scan", lambda: stopped.append(True))
    monkeypatch.setattr(
        QMessageBox, "question",
        staticmethod(lambda *a, **k: QMessageBox.No),
    )
    event = FakeEvent()
    window.closeEvent(event)
    assert event.ignore_called, "close must be refused when the operator says No"
    assert stopped == []
    window.process = None
    window.close()
    app.processEvents()


def test_docker_backend_install_guard(tmp_path, monkeypatch):
    window, app = _window(tmp_path)
    window._tools_backend_mode = "docker"
    messages = []
    monkeypatch.setattr(
        QMessageBox, "information",
        staticmethod(lambda *a, **k: messages.append(a[1] if len(a) > 1 else "")),
    )
    started = []
    monkeypatch.setattr(window, "_start_process", lambda *a, **k: started.append(a))
    window.install_missing_tools()
    assert started == []
    assert messages and "Docker" in str(messages[0])
    window.close()
    app.processEvents()


def test_report_path_copy(tmp_path):
    window, app = _window(tmp_path)
    window.target_input.setText("example.com")
    window._copy_report_path()
    from PySide6.QtWidgets import QApplication
    assert "example.com" in QApplication.clipboard().text()
    window.close()
    app.processEvents()


def test_drag_drop_config_accepts_yaml_only(tmp_path):
    window, app = _window(tmp_path)

    class FakeUrl:
        def __init__(self, path):
            self._path = path

        def toLocalFile(self):
            return self._path

    class FakeMime:
        def __init__(self, paths):
            self._paths = paths

        def hasUrls(self):
            return True

        def urls(self):
            return [FakeUrl(p) for p in self._paths]

    class FakeDragEvent:
        def __init__(self, paths):
            self._mime = FakeMime(paths)
            self.accepted = False

        def mimeData(self):
            return self._mime

        def acceptProposedAction(self):
            self.accepted = True

    ok = FakeDragEvent(["/tmp/config.yaml"])
    window.dragEnterEvent(ok)
    assert ok.accepted

    bad = FakeDragEvent(["/tmp/notes.txt"])
    window.dragEnterEvent(bad)
    assert not bad.accepted
    window.close()
    app.processEvents()
