"""Asset + attack graph screen.

Mixin for gui.app.MainWindow; see that class for composition.
"""
from __future__ import annotations

from PySide6.QtCore import QPointF, QSignalBlocker
from PySide6.QtGui import QPainter, QPen

from gui.workspace import workspace_icon
from gui._shared import *  # noqa: F401,F403


def _count(value: int, singular: str, plural: str = "") -> str:
    unit = singular if value == 1 else plural or singular + "s"
    return f"{value:,} {unit}"


class GraphPlaceholder(QWidget):
    """A neutral illustration for empty and unavailable graph views."""

    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setSpacing(8)
        layout.addStretch()
        layout.addSpacing(100)
        self.title = QLabel()
        self.title.setObjectName("graphEmptyTitle")
        self.caption = QLabel()
        self.caption.setObjectName("graphEmptyCaption")
        self.caption.setWordWrap(True)
        for label in (self.title, self.caption):
            label.setAlignment(Qt.AlignCenter)
            label.setTextFormat(Qt.PlainText)
            layout.addWidget(label)
        layout.addStretch()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.fillRect(self.rect(), QColor("#0b121c"))
        painter.setPen(QPen(QColor("#203044"), 1.5, Qt.SolidLine, Qt.RoundCap))
        for x in range(12, self.width(), 24):
            for y in range(12, self.height(), 24):
                painter.drawPoint(x, y)
        painter.translate(self.width() / 2, self.title.y() - 56)
        points = [
            (0, 0, 12, "#67dfcc"), (-48, -22, 7, "#8bbaff"),
            (-37, 23, 5, "#aca3fb"), (35, -30, 5, "#ffc275"),
            (52, 14, 8, "#8bbaff"), (10, 30, 4, "#67dfcc"),
        ]
        painter.setPen(QPen(QColor("#3c6170"), 1.5))
        for a, b in ((0, 1), (0, 2), (0, 3), (0, 4), (0, 5), (1, 2), (3, 4)):
            painter.drawLine(QPointF(*points[a][:2]), QPointF(*points[b][:2]))
        for x, y, radius, color in points:
            painter.setPen(QPen(QColor(color), 1.5))
            painter.setBrush(QColor("#102636"))
            painter.drawEllipse(QPointF(x, y), radius, radius)
            painter.setPen(Qt.NoPen)
            painter.setBrush(QColor(color))
            painter.drawEllipse(QPointF(x, y), radius * .48, radius * .48)
        painter.end()


class GraphCanvas(QStackedWidget):
    """Create a browser only when a desktop actually displays graph data."""

    def __init__(self):
        super().__init__()
        self._browser = None
        self._content = None
        self._layers = None
        self.placeholder = GraphPlaceholder()
        self.addWidget(self.placeholder)
        self.show_empty("No graph loaded", "Select a saved assessment to view its graph.")

    def show_empty(self, title, caption):
        self._content = None
        self.placeholder.title.setText(title)
        self.placeholder.caption.setText(caption)
        self.setCurrentWidget(self.placeholder)
        if self._browser is not None:
            self._browser.setHtml("")

    def showEvent(self, event):
        super().showEvent(event)
        self._display_pending()

    def setHtml(self, html, base_url=QUrl()):
        if QApplication.platformName() in {"offscreen", "minimal"}:
            self.show_empty("Graph available", "Interactive graphs require a desktop display.")
            return
        self._content = (html, base_url)
        if self.isVisible():
            self._display_pending()

    def _display_pending(self):
        if self._content is None:
            return
        if self._browser is None:
            self._browser = QWebEngineView()
            self._browser.page().setBackgroundColor(QColor("#0b121c"))
            self._browser.loadFinished.connect(self._sync_layers)
            self.addWidget(self._browser)
        self.setCurrentWidget(self._browser)
        self._browser.setHtml(*self._content)
        self._content = None

    def fit(self):
        if self._browser is not None and self.currentWidget() is self._browser:
            self._browser.page().runJavaScript("window.graphViewport?.fit()")

    def set_layers(self, labels: bool, relations: bool):
        self._layers = {"labels": labels, "relations": relations}
        self._sync_layers()

    def _sync_layers(self):
        if self._layers is not None and self.currentWidget() is self._browser:
            # Gravis initializes the SVG after the document's load event.
            self._browser.page().runJavaScript(
                f"window.graphLayers = {json.dumps(self._layers)}; window.graphViewport?.syncLayers()"
            )


class GraphScreenMixin:

    def _build_graph_screen(self) -> QWidget:
        """Screen 2: intelligence graph, analytical filters and attack paths."""
        page = QWidget()
        page.setObjectName("screenGraph")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        tabs = QTabWidget()
        tabs.setObjectName("graphTabs")
        self.graph_tabs = tabs
        tabs.setDocumentMode(True)
        tabs.tabBar().setUsesScrollButtons(True)
        tabs.tabBar().setDrawBase(False)

        graph_widget = QWidget()
        graph_layout = QVBoxLayout(graph_widget)
        graph_layout.setContentsMargins(0, 0, 0, 0)
        graph_layout.setSpacing(0)
        header = QHBoxLayout()
        header.setContentsMargins(12, 10, 12, 10)
        header.setSpacing(8)
        self.graph_search = QLineEdit()
        self.graph_search.setObjectName("graphSearch")
        self.graph_search.setPlaceholderText("Search entities, sources or attributes")
        self.graph_search.setAccessibleName("Search graph")
        self.graph_search.setClearButtonEnabled(True)
        self.graph_search.addAction(workspace_icon("search"), QLineEdit.LeadingPosition)
        header.addWidget(self.graph_search, 1)
        self.graph_filters_button = QPushButton("Filters")
        self.graph_filters_button.setIcon(workspace_icon("filters"))
        self.graph_brief_button = QPushButton("Brief")
        for button in (self.graph_filters_button, self.graph_brief_button):
            button.setObjectName("graphToggle")
            button.setCheckable(True)
            header.addWidget(button)
        self.graph_brief_button.setIcon(workspace_icon("sidebar"))
        self.graph_brief_button.setToolTip("Show or hide the analyst brief")
        self.fit_graph_button = QPushButton("Fit view")
        self.fit_graph_button.setIcon(workspace_icon("fit"))
        self.fit_graph_button.setToolTip("Center the graph and fit it to the canvas")
        self.fit_graph_button.setEnabled(False)
        header.addWidget(self.fit_graph_button)
        graph_layout.addLayout(header)

        self.graph_filters = QWidget()
        filters = QHBoxLayout(self.graph_filters)
        filters.setContentsMargins(12, 0, 12, 10)
        self.graph_type_filter = QComboBox()
        self.graph_relation_filter = QComboBox()
        self.graph_provenance_filter = QComboBox()
        for combo, label, value in (
            (self.graph_type_filter, "All entity types", ""),
            (self.graph_relation_filter, "All relations", ""),
            (self.graph_provenance_filter, "All provenance", "all"),
        ):
            combo.addItem(label, value)
            combo.setAccessibleName(label)
            combo.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
            filters.addWidget(combo, 1)
        self.graph_provenance_filter.addItem("Observed only", "observed")
        self.graph_provenance_filter.addItem("Inferred only", "inferred")
        reset = QPushButton("Reset filters")
        reset.setObjectName("btnGhost")
        reset.clicked.connect(self._reset_graph_filters)
        filters.addWidget(reset)
        self.graph_filters.hide()
        self.graph_filters_button.toggled.connect(self.graph_filters.setVisible)
        graph_layout.addWidget(self.graph_filters)

        self.graph_view = GraphCanvas()
        self.fit_graph_button.clicked.connect(self.graph_view.fit)
        self.graph_summary = QLabel("No graph loaded")
        self.graph_summary.setObjectName("graphSummary")
        self.graph_summary.setWordWrap(True)
        self.graph_aggregate_check = QCheckBox("Group dense types")
        self.graph_labels_check = QCheckBox("Labels")
        self.graph_edges_check = QCheckBox("Relations")
        self.graph_aggregate_check.setChecked(True)
        self.graph_labels_check.setChecked(True)
        self.graph_edges_check.setChecked(True)
        footer = QHBoxLayout()
        footer.setContentsMargins(14, 11, 14, 11)
        footer.setSpacing(16)
        footer.addWidget(self.graph_summary, 1)
        self.graph_aggregate_check.toggled.connect(self.refresh_graph)
        self.graph_labels_check.toggled.connect(self._update_graph_layers)
        self.graph_edges_check.toggled.connect(self._update_graph_layers)
        self._update_graph_layers()
        for check in (self.graph_aggregate_check, self.graph_labels_check, self.graph_edges_check):
            footer.addWidget(check)
        self.graph_legend = QLabel(
            "<span style='color:#63d5c4'>━━</span> Observed &nbsp;&nbsp; "
            "<span style='color:#9cacca'>┄┄</span> Inferred &nbsp;&nbsp; "
            "<span style='color:#fbbf24'>◯</span> Proposed or focused &nbsp;&nbsp; "
            "<span style='color:#fb8190'>◯</span> High risk"
        )
        self.graph_legend.setObjectName("graphLegend")
        self.graph_legend.setContentsMargins(14, 0, 14, 10)
        self.graph_legend.hide()

        self._graph_filter_timer = QTimer(self)
        self._graph_filter_timer.setSingleShot(True)
        self._graph_filter_timer.setInterval(220)
        self._graph_filter_timer.timeout.connect(self.refresh_graph)
        self.graph_search.textChanged.connect(lambda *_: self._graph_filter_timer.start())
        self.graph_type_filter.currentIndexChanged.connect(self.refresh_graph)
        self.graph_relation_filter.currentIndexChanged.connect(self.refresh_graph)
        self.graph_provenance_filter.currentIndexChanged.connect(self.refresh_graph)

        self.graph_brief = QLabel("No saved graph data.")
        self.graph_brief.setObjectName("graphBriefText")
        self.graph_brief.setWordWrap(True)
        self.graph_brief.setTextFormat(Qt.RichText)
        self.graph_brief.setTextInteractionFlags(Qt.TextSelectableByMouse)
        brief_panel = QFrame()
        brief_panel.setObjectName("graphBrief")
        brief_layout = QVBoxLayout(brief_panel)
        brief_layout.setContentsMargins(14, 13, 14, 13)
        brief_title = QLabel("Analyst brief")
        brief_title.setObjectName("graphBriefTitle")
        brief_layout.addWidget(brief_title)
        brief_layout.addWidget(self.graph_brief)
        brief_layout.addStretch(1)
        brief_scroll = QScrollArea()
        brief_scroll.setObjectName("graphBriefScroll")
        brief_scroll.setWidgetResizable(True)
        brief_scroll.setMinimumWidth(248)
        brief_scroll.setMaximumWidth(325)
        brief_scroll.setWidget(brief_panel)
        graph_splitter = QSplitter(Qt.Horizontal)
        graph_splitter.setObjectName("graphSplitter")
        graph_splitter.addWidget(self.graph_view)
        graph_splitter.addWidget(brief_scroll)
        graph_splitter.setStretchFactor(0, 1)
        graph_splitter.setCollapsible(0, False)
        graph_splitter.setCollapsible(1, False)
        graph_splitter.setSizes([900, 310])
        brief_scroll.hide()
        self.graph_brief_button.toggled.connect(brief_scroll.setVisible)
        graph_layout.addWidget(graph_splitter, 1)
        graph_layout.addLayout(footer)
        graph_layout.addWidget(self.graph_legend)
        self.graph_splitter = graph_splitter
        tabs.addTab(graph_widget, "Asset Graph")

        attack_widget = QWidget()
        attack_layout = QVBoxLayout(attack_widget)
        attack_layout.setContentsMargins(0, 0, 0, 0)
        attack_layout.setSpacing(6)
        attack_toolbar = QFrame()
        attack_toolbar.setObjectName("graphToolbar")
        attack_toolbar_layout = QVBoxLayout(attack_toolbar)
        attack_toolbar_layout.setContentsMargins(12, 9, 12, 9)
        self.attack_graph_summary = QLabel("No attack graph loaded")
        self.attack_graph_summary.setWordWrap(True)
        self.attack_graph_summary.setObjectName("graphSummary")
        attack_toolbar_layout.addWidget(self.attack_graph_summary)
        attack_legend = QLabel(
            "<span style='color:#35c7b1'>●</span> established path &nbsp; "
            "<span style='color:#fbbf24'>●</span> proposed probe &nbsp; "
            "<span style='color:#f87171'>●</span> vulnerability"
        )
        attack_legend.setObjectName("graphLegend")
        attack_toolbar_layout.addWidget(attack_legend)
        attack_layout.addWidget(attack_toolbar)

        attack_brief = QFrame()
        attack_brief.setObjectName("graphBrief")
        attack_brief_layout = QVBoxLayout(attack_brief)
        attack_brief_layout.setContentsMargins(14, 13, 14, 13)
        probe_caption = QLabel("Operation brief")
        probe_caption.setObjectName("graphBriefTitle")
        attack_brief_layout.addWidget(probe_caption)
        self.probe_plan_label = QLabel("Probe plan: not recorded")
        self.probe_plan_label.setWordWrap(True)
        self.probe_plan_label.setObjectName("opsSecondary")
        attack_brief_layout.addWidget(self.probe_plan_label)
        self.probe_plan_table = QTableWidget(0, 2)
        self.probe_plan_table.setHorizontalHeaderLabels(["Reason not proposed", "Surfaces"])
        self.probe_plan_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.probe_plan_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.probe_plan_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.probe_plan_table.setMinimumHeight(180)
        attack_brief_layout.addWidget(self.probe_plan_table, 1)

        self.attack_graph_view = GraphCanvas()
        attack_splitter = QSplitter(Qt.Horizontal)
        attack_splitter.setObjectName("graphSplitter")
        attack_splitter.addWidget(self.attack_graph_view)
        attack_splitter.addWidget(attack_brief)
        attack_splitter.setStretchFactor(0, 1)
        attack_splitter.setCollapsible(0, False)
        attack_splitter.setCollapsible(1, False)
        attack_splitter.setSizes([900, 320])
        attack_layout.addWidget(attack_splitter, 1)
        self.attack_graph_splitter = attack_splitter
        tabs.addTab(attack_widget, "Attack Graph")

        layout.addWidget(tabs, 1)
        return page

    def generate_attack_plan(self):
        self.run_module_action("attack_planner")

    def _attack_plan_path(self) -> Path:
        target = self._target_output_name()
        return self._assessment_dir() / f"{target}_attack_plan.md"

    def _update_graph_layers(self):
        self.graph_view.set_layers(
            self.graph_labels_check.isChecked(), self.graph_edges_check.isChecked()
        )

    def _reset_graph_filters(self):
        with QSignalBlocker(self.graph_search):
            self.graph_search.clear()
        for combo in (self.graph_type_filter, self.graph_relation_filter, self.graph_provenance_filter):
            with QSignalBlocker(combo):
                combo.setCurrentIndex(0)
        self.refresh_graph()

    def refresh_graph(self):
        self._graph_filter_timer.stop()
        self._load_graph(self.current_assets)

    def _sync_graph_filter(self, combo: QComboBox, label: str, values: list[str]) -> None:
        """Refresh a graph filter without losing the analyst's selection."""
        selected = str(combo.currentData() or "")
        combo.blockSignals(True)
        combo.clear()
        combo.addItem(label, "")
        for value in values:
            combo.addItem(value.replace("_", " ").title(), value)
        index = combo.findData(selected)
        combo.setCurrentIndex(index if index >= 0 else 0)
        combo.blockSignals(False)

    def _graph_brief_html(self, analysis: dict, filtered: bool) -> str:
        provenance = analysis.get("provenance") or {}
        pivots = analysis.get("pivots") or []
        relations = list((analysis.get("relations") or {}).items())[:4]
        types = list((analysis.get("types") or {}).items())[:5]
        pivot_rows = "".join(
            "<li><b>{}</b><br><span style='color:#99acc0'>{} · {}</span></li>".format(
                html_escape(str(pivot.get("label", ""))[:72]),
                html_escape(str(pivot.get("type", "unknown")).replace("_", " ")),
                _count(int(pivot.get("degree", 0) or 0), "link"),
            )
            for pivot in pivots
        ) or "<li>No connected pivots in this view</li>"
        relation_text = ", ".join(
            f"{html_escape(name.replace('_', ' ').lower())} ({count})"
            for name, count in relations
        ) or "none"
        type_text = ", ".join(
            f"{html_escape(name.replace('_', ' '))} ({count})"
            for name, count in types
        ) or "none"
        scope_note = (
            "<p style='color:#fbbf24'><b>Focused view</b><br>One-hop context is retained around matching entities.</p>"
            if filtered else ""
        )
        return (
            "<style>p {margin: 0 0 14px; line-height: 125%} b {color: #dceaf5}"
            "ol {margin-left: -14px} li {margin-bottom: 6px}</style>"
            + scope_note
            + "<p><b>Structure</b><br>"
            + _count(analysis.get("components", 0), "component") + " · "
            + f"{analysis.get('isolated', 0)} isolated · "
            + f"density {float(analysis.get('density', 0.0)):.3f}</p>"
            + "<p><b>Provenance</b><br>"
            + f"{provenance.get('observed', 0)} observed · "
            + f"{provenance.get('inferred', 0)} inferred · "
            + f"{provenance.get('proposed', 0)} proposed</p>"
            + "<p><b>Evidence coverage</b><br>"
            + _count(analysis.get("source_count", 0), "distinct source") + "<br>"
            + f"{analysis.get('affected', 0)} affected · {analysis.get('high_risk', 0)} high risk</p>"
            + f"<p><b>Entity mix</b><br>{type_text}</p>"
            + f"<p><b>Relations</b><br>{relation_text}</p>"
            + f"<p><b>Priority pivots</b></p><ol>{pivot_rows}</ol>"
        )

    def _load_graph(self, assets: dict):
        query = self.graph_search.text().strip()
        raw_graph = build_display_graph(
            assets,
            aggregate=False,
            aggregate_threshold=10,
            # Annotate from the filtered set so the graph's "what hurts
            # here" markers match what the triage table is showing.
            findings=self._filtered_findings,
        )
        self._sync_graph_filter(
            self.graph_type_filter,
            "All entity types",
            sorted({str(node.get("type")) for node in raw_graph["nodes"] if node.get("type")}),
        )
        self._sync_graph_filter(
            self.graph_relation_filter,
            "All relations",
            sorted({str(edge.get("type")) for edge in raw_graph["edges"] if edge.get("type")}),
        )
        asset_type = str(self.graph_type_filter.currentData() or "")
        relation = str(self.graph_relation_filter.currentData() or "")
        provenance = str(self.graph_provenance_filter.currentData() or "all")
        # Focused entity searches must inspect real entities, not aggregate
        # placeholders. Outside a focus search the operator controls grouping.
        aggregate = self.graph_aggregate_check.isChecked() and not (query or asset_type)
        graph = build_display_graph(
            assets,
            aggregate=aggregate,
            aggregate_threshold=10,
            findings=self._filtered_findings,
        )
        graph = filter_display_graph(
            graph,
            query=query,
            asset_type=asset_type,
            relation=relation,
            provenance=provenance,
        )
        nodes = graph["nodes"]
        edges = graph["edges"]
        meta = graph.get("meta", {})
        raw_nodes = len(raw_graph["nodes"])
        raw_edges = len(raw_graph["edges"])
        analysis = analyze_display_graph(graph)
        active = sum(bool(combo.currentIndex()) for combo in (
            self.graph_type_filter, self.graph_relation_filter, self.graph_provenance_filter
        ))
        self.graph_filters_button.setText(f"Filters ({active})" if active else "Filters")
        self.fit_graph_button.setEnabled(bool(nodes))
        self.graph_legend.setVisible(bool(nodes))
        self.graph_summary.setText("     ".join((
            _count(len(nodes), "entity", "entities"),
            _count(len(edges), "relation"),
            _count(analysis["components"], "component"),
        )))
        self.graph_summary.setToolTip(
            f"Full graph  ·  {_count(raw_nodes, 'entity', 'entities')} and {_count(raw_edges, 'relation')}"
        )
        self.graph_brief.setText(
            self._graph_brief_html(analysis, bool(meta.get("filtered")))
        )

        if not nodes:
            if raw_nodes:
                self.graph_view.show_empty("No matching entities", "Clear the search or reset your filters.")
            else:
                self.graph_view.show_empty("No graph data", "This assessment has no saved entities.")
            self._graph_render_key = None
            return

        # Keep the current viewport on identical refreshes.
        render_key = hash(json.dumps(graph, sort_keys=True, default=str))
        if getattr(self, "_graph_render_key", None) == render_key:
            return
        self._graph_render_key = render_key
        html = render_gravis_html(
            graph,
            show_labels=True,
            show_edges=True,
            height=max(640, self.graph_view.height() - 20),
        )
        self.graph_view.setHtml(html, QUrl.fromLocalFile(str(ROOT_DIR)))

    def _attack_graph_path(self) -> Path:
        target = self._target_output_name()
        return self._assessment_dir() / "attack_graph.json"

    def _load_attack_graph(self):
        if not hasattr(self, "attack_graph_view"):
            return
        data = self._read_json(self._attack_graph_path(), {})
        self.current_attack_graph = data if isinstance(data, dict) else {}
        self.refresh_attack_graph()

    def refresh_attack_graph(self):
        if not hasattr(self, "attack_graph_view"):
            return
        graph = self.current_attack_graph if isinstance(self.current_attack_graph, dict) else {}
        nodes = graph.get("nodes") or []
        edges = graph.get("edges") or []
        plan = graph.get("probe_plan") or {}

        if not nodes:
            self.attack_graph_summary.setText("No attack graph loaded")
            self.probe_plan_label.setText(
                "Probe plan: not recorded — enable Engagement → Attack graph "
                "(--pentest) and run."
            )
            self.probe_plan_table.setRowCount(0)
            self.attack_graph_view.show_empty(
                "No saved attack graph", "This assessment has no graph to display."
            )
            self._attack_render_key = None
            return

        proposed = sum(1 for edge in edges if (edge.get("attrs") or {}).get("proposed"))
        inferred = sum(1 for edge in edges if (edge.get("attrs") or {}).get("inferred"))
        vulnerabilities = sum(
            1 for node in nodes if str(node.get("type", "")).lower() == "vuln"
        )
        goals = sum(
            1 for node in nodes if str(node.get("type", "")).lower() == "goal"
        )
        self.attack_graph_summary.setText(
            f"Attack model: {len(nodes)} entities · {len(edges)} transitions  |  "
            f"{len(edges) - proposed - inferred} established · {inferred} inferred · "
            f"{proposed} proposed · {vulnerabilities} vulnerabilities · {goals} objectives"
        )
        if plan:
            self.probe_plan_label.setText(
                f"ceiling {plan.get('risk_ceiling', '?')} | "
                f"{plan.get('surfaces_considered', 0)} surfaces considered | "
                f"{plan.get('probes_proposed', 0)} probes proposed | "
                f"cap {plan.get('capped_at', '-')}"
            )
            reasons = sorted(
                (plan.get("not_proposed") or {}).items(),
                key=lambda kv: -int(kv[1] or 0),
            )
        else:
            self.probe_plan_label.setText("Probe plan: not recorded in this artifact")
            reasons = []
        self.probe_plan_table.setRowCount(len(reasons))
        for row, (reason, count) in enumerate(reasons):
            self.probe_plan_table.setItem(row, 0, QTableWidgetItem(str(reason)))
            count_item = QTableWidgetItem(str(count))
            count_item.setData(Qt.UserRole, int(count))
            self.probe_plan_table.setItem(row, 1, count_item)

        html = render_attack_html(
            graph,
            show_labels=len(nodes) <= 40,
            height=max(560, self.attack_graph_view.height() - 20),
        )
        render_key = (
            len(nodes),
            len(edges),
            str(nodes[0].get("id", "")) if nodes else "",
            str(nodes[-1].get("id", "")) if nodes else "",
        )
        if getattr(self, "_attack_render_key", None) == render_key:
            return
        self._attack_render_key = render_key
        self.attack_graph_view.setHtml(html, QUrl.fromLocalFile(str(ROOT_DIR)))
