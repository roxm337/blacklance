"""Desktop GUI for OSINT Agent — window shell and composition.

The per-screen behaviour lives in mixin modules under gui/screens/ and
gui/common.py; MainWindow composes them. Pure helpers and constants are
in gui/_shared.py.
"""
from __future__ import annotations

from gui._shared import *  # noqa: F401,F403
from gui.screens.run import RunScreenMixin
from gui.screens.triage import TriageScreenMixin
from gui.screens.graph import GraphScreenMixin
from gui.screens.data import DataScreenMixin
from gui.screens.schema import SchemaScreenMixin
from gui.screens.authz import AuthzScreenMixin
from gui.screens.cspt import CsptScreenMixin
from gui.screens.orm import OrmScreenMixin
from gui.screens.report import ReportScreenMixin
from gui.screens.settings import SettingsScreenMixin
from gui.common import CommonMixin
from gui.screens.overview import Overview
from gui.review import ReviewDialog, VERDICTS, review_verdict
from gui.workspace import NavigationButton, workspace_icon


class MainWindow(RunScreenMixin, TriageScreenMixin, GraphScreenMixin, DataScreenMixin, SchemaScreenMixin, AuthzScreenMixin, CsptScreenMixin, OrmScreenMixin, ReportScreenMixin, SettingsScreenMixin, CommonMixin, QMainWindow):
    SCREEN_DEFS = [
        ("run", "Run",
         "Control room: mission setup, run controls, live log"),
        ("triage", "Triage",
         "Findings triage: filters, verdicts, detail pane"),
        ("graph", "Graph",
         "Asset graph and attack graph with probe plan"),
        ("data", "Data",
         "Assets, modules, evidence and submissions"),
        ("schema", "Schema",
         "I2 stateful API schema testing: fuzz plan, graded failure tiers, "
         "replay and repro"),
        ("authz", "Authz",
         "I3 authorization matrix: identity × object cells, canary proofs, "
         "session and sharing checks"),
        ("cspt", "CSPT",
         "I4 client-side path traversal: inject points, resolved escapes, "
         "impact replays"),
        ("orm", "ORM Leak",
         "I5 ORM / filter leaks: probe surfaces, cross-identity rows, "
         "seeded-record canaries"),
        ("report", "Report",
         "Report, attack plan and summary JSON"),
        ("settings", "Settings",
         "LLM, runtime, scanner, tools and config editor"),
        ("overview", "Overview", "Review saved assessment records"),
    ]
    # Keep the original stack indexes and number shortcuts stable.
    NAV_GROUPS = (
        ("Workspace", ("overview", "run", "triage", "graph", "data", "report")),
        ("Analysis", ("schema", "authz", "cspt", "orm")),
        ("", ("settings",)),
    )
    # Derived, not hard-coded: inserting a screen above Graph used to silently
    # point the graph auto-refresh at whatever screen moved into that slot.
    SCREEN_GRAPH_INDEX = [index for index, entry in enumerate(SCREEN_DEFS)
                          if entry[0] == "graph"][0]

    def __init__(self):
        super().__init__()
        self.setWindowTitle("BlackLance")
        self.setWindowIcon(workspace_icon("brand"))
        self._settings = QSettings("osintAgent", "gui")
        self.process: QProcess | None = None
        self.running_report = False
        self.report_after_process = False
        self.current_assets = {"nodes": [], "edges": []}
        self.current_module = {}
        self.current_evidence = {"items": []}
        self._read_errors: list[str] = []
        self.current_findings: list[dict] = []
        self.current_attack_graph: dict = {}
        self._identity_records: list[dict] = []
        self._triage: dict = {}
        self._findings_sort: list = [3, Qt.DescendingOrder]
        self._filtered_findings: list[dict] = []
        self.output_dir = ROOT_DIR / "reports"
        self._assessment_context = None
        self._pending_assessment = None
        self._loaded_assessment_path = None
        self._overview_context = ""
        self._sidebar_preference = self._settings.value("compactSidebar", False, type=bool)
        self.config_path = ROOT_DIR / "config.yaml"
        self._run_started_at: float | None = None
        # Modules this run will touch: 1 for Single module / module actions,
        # the full registry otherwise. The progress denominator must match
        # the run's scope or a single-module run crawls at 2% forever.
        self._run_scope_total = len(get_all_module_ids())
        self._recent_targets: list[str] = list(
            self._settings.value("recent_targets", "", type=str).split(";;")
        ) if self._settings.value("recent_targets", "", type=str) else []
        self.nav_badges: list[QLabel] = []
        self.run_splitter: QSplitter | None = None
        self.finding_splitter: QSplitter | None = None
        # Timers exist before _build_ui so signal wiring in it is safe.
        self._elapsed_timer = QTimer(self)
        self._elapsed_timer.setInterval(1000)
        self._elapsed_timer.timeout.connect(self._tick_run_progress)
        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(750)
        self._poll_timer.timeout.connect(self._poll_run_state)
        # Debounced reload: typing a target must not re-read disk per keystroke.
        self._target_reload_timer = QTimer(self)
        self._target_reload_timer.setSingleShot(True)
        self._target_reload_timer.setInterval(600)
        self._target_reload_timer.timeout.connect(self.load_results)
        self._build_ui()
        # Drag a .yaml/.yml onto the window to load it as the config.
        self.setAcceptDrops(True)
        self.target_input.textChanged.connect(
            lambda *_: self._target_reload_timer.start()
        )
        self._restore_window_state()
        self._apply_style()
        self._load_settings_form()
        self._refresh_module_list()
        self._refresh_key_status()
        self._refresh_tools_status()
        self._prefer_llm_if_ready()
        self._update_operation_context()
        # First window of a session opens on data, not on empty widgets.
        last_target = self._settings.value("target", "", type=str)
        if last_target:
            self.target_input.setText(last_target)
        try:
            self.load_results()
        except Exception:
            pass  # a corrupt state file must never block startup
        self._target_reload_timer.stop()

    def _build_ui(self):
        root = QWidget()
        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self._build_nav_rail())

        workspace = QVBoxLayout()
        workspace.setSpacing(18)
        workspace.setContentsMargins(22, 14, 22, 16)
        layout.addLayout(workspace, 1)
        header = QHBoxLayout()
        header.setSpacing(10)
        self.sidebar_toggle = QToolButton()
        self.sidebar_toggle.setObjectName("sidebarToggle")
        self.sidebar_toggle.setIcon(workspace_icon("sidebar"))
        self.sidebar_toggle.setFixedSize(32, 32)
        self.sidebar_toggle.clicked.connect(self._toggle_sidebar)
        header.addWidget(self.sidebar_toggle)
        self.page_title = QLabel()
        self.page_title.setObjectName("pageTitle")
        header.addWidget(self.page_title)
        header.addStretch(1)
        self.config_chip = QLabel(self.config_path.name)
        self.config_chip.setToolTip(str(self.config_path))
        self.output_chip = QLabel(self._display_path(self.output_dir, 3))
        self.output_chip.setToolTip(str(self.output_dir))
        for chip in (self.config_chip, self.output_chip):
            chip.setObjectName("contextChip")
            chip.setTextFormat(Qt.PlainText)
            chip.setMinimumWidth(0)
            chip.setMaximumWidth(215)
            header.addWidget(chip)
        self.status_label = QLabel("Idle")
        self.status_label.setObjectName("status")
        self.status_label.setProperty("state", "idle")
        self.status_label.setAlignment(Qt.AlignCenter)
        header.addWidget(self.status_label)
        workspace.addLayout(header)

        self.screen_stack = QStackedWidget()
        self.screen_stack.setObjectName("screenStack")
        # Build order must match SCREEN_DEFS (rail index == stack index).
        self.screen_stack.addWidget(self._build_run_screen())
        self.screen_stack.addWidget(self._build_triage_screen())
        self.screen_stack.addWidget(self._build_graph_screen())
        self.screen_stack.addWidget(self._build_data_screen())
        self.screen_stack.addWidget(self._build_schema_screen())
        self.screen_stack.addWidget(self._build_authz_screen())
        self.screen_stack.addWidget(self._build_cspt_screen())
        self.screen_stack.addWidget(self._build_orm_screen())
        self.screen_stack.addWidget(self._build_report_screen())
        self.screen_stack.addWidget(self._build_settings_panel())
        self.overview = Overview()
        self.overview.navigate.connect(self._open_record)
        self.overview.summary_button.clicked.connect(self._open_review_summary)
        self.screen_stack.addWidget(self.overview)
        workspace.addWidget(self.screen_stack, 1)

        self.statusBar()

        self.setCentralWidget(root)
        self._build_menu()

    def _build_nav_rail(self) -> QWidget:
        self.nav_scroll = QScrollArea()
        self.nav_scroll.setObjectName("navRail")
        self.nav_scroll.setWidgetResizable(True)
        self.nav_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        rail = QWidget()
        rail.setObjectName("railContent")
        column = QVBoxLayout(rail)
        column.setContentsMargins(10, 14, 10, 12)
        column.setSpacing(4)
        brand = QHBoxLayout()
        brand.setContentsMargins(8, 0, 0, 12)
        mark = QLabel()
        mark.setPixmap(workspace_icon("brand").pixmap(28, 28))
        brand.addWidget(mark)
        self.wordmark = QLabel("BlackLance")
        self.wordmark.setObjectName("title")
        brand.addWidget(self.wordmark, 1)
        column.addLayout(brand)
        self.nav_group = QButtonGroup(self)
        self.nav_buttons = []
        self.nav_headings = []
        for index, (key, label, tip) in enumerate(self.SCREEN_DEFS):
            button = NavigationButton(key, label)
            button.setToolTip(f"{tip}  ({self._screen_shortcut(index)})")
            button.setIconSize(QSize(28, 19))
            button.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
            self.nav_group.addButton(button, index)
            self.nav_buttons.append(button)
            self.nav_badges.append(button.badge)
        self.nav_group.idClicked.connect(self.show_screen)
        for name, keys in self.NAV_GROUPS:
            if name:
                heading = QLabel(name)
                heading.setObjectName("navSection")
                self.nav_headings.append(heading)
                column.addWidget(heading)
            else:
                column.addStretch(1)
            for key in keys:
                column.addWidget(self.nav_buttons[self._screen_index(key)])
        self.nav_scroll.setWidget(rail)
        return self.nav_scroll

    def _toggle_sidebar(self):
        self._sidebar_preference = not self._sidebar_compact
        if QApplication.platformName() != "offscreen":
            self._settings.setValue("compactSidebar", self._sidebar_preference)
        self._set_sidebar(self._sidebar_preference)

    def _set_sidebar(self, compact):
        if getattr(self, "_sidebar_compact", None) == compact:
            return
        self._sidebar_compact = compact
        self.nav_scroll.setFixedWidth(74 if compact else 203)
        self.wordmark.setVisible(not compact)
        for heading in self.nav_headings:
            heading.setVisible(not compact)
        for button in self.nav_buttons:
            button.setToolButtonStyle(Qt.ToolButtonIconOnly if compact else Qt.ToolButtonTextBesideIcon)
        tip = "Expand sidebar" if compact else "Collapse sidebar"
        self.sidebar_toggle.setToolTip(tip)
        self.sidebar_toggle.setAccessibleName(tip)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        narrow = self.width() < 1210
        if hasattr(self, "sidebar_toggle") and narrow != (event.oldSize().width() < 1210):
            self._set_sidebar(self._sidebar_preference or narrow)

    def show_screen(self, index: int) -> None:
        """Switch the stacked screen and keep the location and selection in sync."""
        if not 0 <= index < self.screen_stack.count():
            return
        self.screen_stack.setCurrentIndex(index)
        button = self.nav_buttons[index]
        self.page_title.setText(button.accessibleName())
        button.setChecked(True)
        self.nav_scroll.ensureWidgetVisible(button, 0, 4)
        if self.screen_stack.currentWidget() is self.overview:
            self._refresh_nav_badges()
        if QApplication.platformName() != "offscreen":
            self._settings.setValue("screen", index)

    def _open_review_summary(self):
        selected = self.assessment_combo.currentData()
        try:
            store = AssessmentStore(self.output_dir, self.target_input.text())
            if (not selected or (str(store.root), store.origin) != self._assessment_context
                    or str(store.directory(selected).resolve()) != self._loaded_assessment_path):
                raise ValueError("Selection changed")
        except (OSError, ValueError):
            self.statusBar().showMessage("Select a saved assessment and let it finish loading.", 4000)
            return
        choices = [(self.assessment_combo.itemData(i), self.assessment_combo.itemText(i))
                   for i in range(self.assessment_combo.count())]
        dialog = ReviewDialog(self, store, selected, choices)
        dialog.exec()
        dialog.deleteLater()

    def _open_record(self, key):
        self.show_screen(self._screen_index(key))
        if key == "data":
            self.data_tabs.setCurrentWidget(self.evidence_page)
        elif key == "report":
            self.report_tabs.setCurrentWidget(self.report_preview)

    @classmethod
    def _screen_index(cls, key: str) -> int:
        """Stack index of a named screen, so callers never hard-code a slot."""
        for index, entry in enumerate(cls.SCREEN_DEFS):
            if entry[0] == key:
                return index
        return -1

    @classmethod
    def _screen_shortcut(cls, index: int) -> str:
        if index == cls._screen_index("overview"):
            return "Ctrl+Home"
        return f"Ctrl+{(index + 1) % 10}"

    def _refresh_nav_badges(self):
        """Populate nav-rail count badges so triage volume is visible at a glance."""
        if not self.nav_badges:
            return
        # Triage (index 1) carries the open-findings count. Verdicts live in
        # the _triage dict; some loaded findings also embed one inline.
        findings = self.current_findings if isinstance(self.current_findings, list) else []
        triage_count = sum(review_verdict(item, self._triage) not in VERDICTS for item in findings)
        self._set_nav_badge(1, triage_count, "untriaged finding(s)")
        if self.screen_stack.currentWidget() is self.overview:
            saved = bool(self.assessment_combo.currentData())
            self.overview.summary_button.setEnabled(saved)
            self.overview.summary_button.setToolTip(
                "Compare and export saved review counts" if saved else
                "Select a saved assessment in Run to view its review summary"
            )
            self.overview.refresh(
                self._overview_context, findings, triage_count,
                len(self.current_evidence.get("items") or []),
                bool(self.report_path_label.toolTip()), self._read_errors,
            )

    def _set_nav_badge(self, index: int, count: int, noun: str):
        if not 0 <= index < len(self.nav_badges):
            return
        badge = self.nav_badges[index]
        if count > 0:
            badge.setText(str(count) if count < 100 else "99+")
            badge.setToolTip(f"{count} {noun}")
            badge.show()
        else:
            badge.clear()
            badge.hide()

    def _build_menu(self):
        file_menu = self.menuBar().addMenu("File")
        open_output = QAction("Choose Output Directory", self)
        open_output.triggered.connect(self.choose_output_dir)
        file_menu.addAction(open_output)

        use_config = QAction("Use Config File...", self)
        use_config.setShortcut(QKeySequence("Ctrl+O"))
        use_config.triggered.connect(self.choose_config_file)
        file_menu.addAction(use_config)

        open_target = QAction("Open Target Folder", self)
        open_target.triggered.connect(self.open_target_folder)
        file_menu.addAction(open_target)

        reload_report = QAction("Reload Current Results", self)
        reload_report.setShortcuts([QKeySequence("F5"), QKeySequence("Ctrl+R")])
        reload_report.triggered.connect(self.load_results)
        file_menu.addAction(reload_report)

        # Populated on demand so the menu never shows a stale list.
        self.recent_targets_menu = file_menu.addMenu("Recent Targets")
        self.recent_targets_menu.aboutToShow.connect(self._populate_recent_targets)

        file_menu.addSeparator()
        export_csv = QAction("Export Findings as CSV...", self)
        export_csv.triggered.connect(self._export_findings_csv)
        file_menu.addAction(export_csv)

        file_menu.addSeparator()
        quit_action = QAction("Quit", self)
        quit_action.setShortcut(QKeySequence("Ctrl+Q"))
        quit_action.triggered.connect(self.close)
        file_menu.addAction(quit_action)

        operation_menu = self.menuBar().addMenu("Operation")
        run_action = QAction("Run", self)
        run_action.setShortcut(QKeySequence("Ctrl+Return"))
        run_action.triggered.connect(self.start_scan)
        operation_menu.addAction(run_action)

        stop_action = QAction("Stop", self)
        stop_action.setShortcut(QKeySequence("Ctrl+."))
        stop_action.triggered.connect(self.stop_scan)
        operation_menu.addAction(stop_action)

        report_action = QAction("Generate Report", self)
        report_action.triggered.connect(self.generate_report)
        operation_menu.addAction(report_action)

        settings_menu = self.menuBar().addMenu("Settings")
        reload_settings = QAction("Reload Config", self)
        reload_settings.triggered.connect(self._load_settings_form)
        settings_menu.addAction(reload_settings)

        save_settings = QAction("Save Config", self)
        save_settings.triggered.connect(self._save_settings_form)
        settings_menu.addAction(save_settings)

        help_menu = self.menuBar().addMenu("Help")
        shortcuts_action = QAction("Keyboard Shortcuts", self)
        shortcuts_action.triggered.connect(self._show_shortcuts)
        help_menu.addAction(shortcuts_action)
        about_action = QAction("About", self)
        about_action.triggered.connect(self._show_about)
        help_menu.addAction(about_action)

        # Ctrl+<n> jumps to the screen at that rail position.
        for index in range(len(self.SCREEN_DEFS)):
            shortcut = QShortcut(
                QKeySequence(self._screen_shortcut(index)), self)
            shortcut.setContext(Qt.ApplicationShortcut)
            shortcut.activated.connect(lambda i=index: self.show_screen(i))

    # Controls r10xM takes ownership of while it is on: it pins them to the
    # maximum-autonomous preset and disables them so the run is unambiguous.
    _R10XM_OWNED = ("mode_combo", "stage_filter_combo", "module_combo",
                    "active_check", "pentest_check", "execute_check",
                    "risk_combo")

    def _set_status(self, state: str, text: str, ops_text: str | None = None):
        """Drive the header pill and ops-strip badge from one state value.

        `state` is one of idle / busy / ok / error; theme.qss styles each via
        `[state="..."]` so a failure can never look like a success.
        """
        self.status_label.setText(text)
        self.status_label.setProperty("state", state)
        self.status_label.style().unpolish(self.status_label)
        self.status_label.style().polish(self.status_label)
        if hasattr(self, "operation_state_label"):
            self.operation_state_label.setText(ops_text or text)
            self.operation_state_label.setProperty("state", state)
            self.operation_state_label.style().unpolish(self.operation_state_label)
            self.operation_state_label.style().polish(self.operation_state_label)
        self._refresh_window_title(state, text)

    def _refresh_window_title(self, state: str = "idle", text: str = ""):
        """Keep the OS title bar informative: target + current state.

        Operators running several windows side-by-side need to tell them
        apart without focusing each one, and a scan's state should be
        readable from the taskbar/dock.
        """
        target = self.target_input.text().strip() if hasattr(self, "target_input") else ""
        title = "BlackLance"
        if target:
            title += f" — {target}"
        state_word = {"idle": "Ready", "busy": "Running", "ok": "OK", "error": "Error"}.get(state)
        if state_word and state != "idle":
            detail = f": {text}" if text and text != state_word else ""
            title += f" — {state_word}{detail}"
        self.setWindowTitle(title)


def main():
    app = QApplication(sys.argv)
    # Fusion gives consistent cross-platform rendering under our stylesheet
    # (macOS native style ignores large parts of a QSS theme).
    app.setStyle("Fusion")
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
