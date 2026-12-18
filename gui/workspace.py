"""Shared desktop navigation and review widgets."""
from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QKeySequence, QShortcut, QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap, QPolygonF
from PySide6.QtWidgets import (
    QLabel, QLineEdit, QPushButton, QToolButton, QVBoxLayout, QWidget,
)


def workspace_icon(key: str) -> QIcon:
    """Draw the sidebar symbols in a common 24-unit coordinate system."""
    icon = QIcon()
    for state, ink in ((QIcon.Off, "#a3b3c9"), (QIcon.On, "#72ead3")):
        pixmap = QPixmap(72, 72)
        pixmap.setDevicePixelRatio(3)
        pixmap.fill(Qt.transparent)
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setPen(QPen(QColor(ink), 1.7, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))

        def line(*points):
            painter.drawPolyline(QPolygonF([QPointF(x, y) for x, y in points]))

        def box(x, y, w, h):
            painter.drawRoundedRect(QRectF(x, y, w, h), 1.6, 1.6)

        if key == "overview":
            for x in (3, 13.5):
                for y in (3, 13.5):
                    box(x, y, 7.5, 7.5)
        elif key == "run":
            line((2, 12), (6, 12), (10, 4), (14, 20), (18, 12), (22, 12))
        elif key == "triage":
            box(4, 4, 16, 17)
            line((8, 12), (11, 15), (16, 10))
            line((9, 2), (15, 2))
        elif key == "graph":
            line((11, 7), (6, 16), (18, 16), (13, 7))
            painter.setBrush(QColor("#111820"))
            for x, y in ((12, 5), (5, 17), (19, 17)):
                painter.drawEllipse(QPointF(x, y), 3, 3)
        elif key == "data":
            painter.drawEllipse(QRectF(4, 3, 16, 6))
            for y in (6, 12):
                path = QPainterPath(QPointF(4, y))
                path.lineTo(4, y + 6)
                path.cubicTo(4, y + 10, 20, y + 10, 20, y + 6)
                path.lineTo(20, y)
                painter.drawPath(path)
        elif key == "schema":
            line((7, 5), (2, 12), (7, 19))
            line((17, 5), (22, 12), (17, 19))
            line((14, 3), (10, 21))
        elif key == "authz":
            box(4, 10, 16, 11)
            painter.drawArc(QRectF(7, 2, 10, 12), 0, 180 * 16)
            for x in (7, 17):
                line((x, 8), (x, 10))
            line((12, 14), (12, 17))
        elif key == "cspt":
            box(2, 4, 20, 16)
            line((2, 9), (22, 9))
            line((6, 6.5), (7, 6.5))
        elif key == "orm":
            line((3, 4), (21, 4), (14, 12), (14, 19), (10, 21), (10, 12), (3, 4))
        elif key == "report":
            line((5, 2), (14, 2), (19, 7), (19, 22), (5, 22), (5, 2))
            line((14, 2), (14, 7), (19, 7))
            for y in (12, 16):
                line((9, y), (15, y))
        elif key == "settings":
            for x, y in ((5, 7), (12, 16), (19, 10)):
                line((x, 3), (x, y - 2))
                line((x, y + 2), (x, 21))
                painter.drawEllipse(QPointF(x, y), 2, 2)
        elif key == "sidebar":
            box(2, 4, 20, 16)
            line((9, 4), (9, 20))
        elif key == "fit":
            for x, dx in ((3, 6), (21, -6)):
                for y, dy in ((3, 6), (21, -6)):
                    line((x + dx, y), (x, y), (x, y + dy))
        elif key == "filters":
            line((3, 8), (6, 8))
            line((12, 8), (21, 8))
            line((3, 16), (12, 16))
            line((18, 16), (21, 16))
            for x, y in ((9, 8), (15, 16)):
                painter.drawEllipse(QPointF(x, y), 2.6, 2.6)
        elif key in ("outline", "compact"):
            for y in (5, 12, 19) if key == "outline" else (6, 10, 14, 18):
                if key == "outline":
                    line((3, y), (5, y))
                    line((9, y), (21, y))
                else:
                    line((3, y), (21, y))
        elif key == "search":
            painter.drawEllipse(QPointF(10, 10), 7, 7)
            line((15, 15), (21, 21))
        elif key == "brand":
            painter.setPen(Qt.NoPen)
            for color, vertices in (
                ("#70ead3", [(2, 20), (11, 3), (17, 3), (8, 20)]),
                ("#38bda9", [(11, 20), (20, 3), (22, 3), (18, 20)]),
            ):
                painter.setBrush(QColor(color))
                painter.drawPolygon(QPolygonF([QPointF(x, y) for x, y in vertices]))
        else:
            raise ValueError(f"Unknown workspace icon {key}")
        painter.end()
        icon.addPixmap(pixmap, QIcon.Normal, state)
    return icon


class NavigationButton(QToolButton):
    """The count follows the button even when scrollbars change its width."""

    def __init__(self, key, label):
        super().__init__()
        self.setObjectName("navButton")
        self.setCheckable(True)
        self.setIcon(workspace_icon(key))
        self.setText(label)
        self.setAccessibleName(label)
        self.setCursor(Qt.PointingHandCursor)
        self.setFixedHeight(39)
        self.badge = QLabel(self)
        self.badge.setObjectName("navBadge")
        self.badge.setAlignment(Qt.AlignCenter)
        self.badge.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.badge.hide()

    def initStyleOption(self, option):
        super().initStyleOption(option)
        if option.toolButtonStyle == Qt.ToolButtonTextBesideIcon:
            option.text = "\u2002" + option.text

    def resizeEvent(self, event):
        super().resizeEvent(event)
        compact = self.toolButtonStyle() == Qt.ToolButtonIconOnly
        self.badge.setGeometry(self.width() - (22 if compact else 35),
                               0 if compact else 10, 22 if compact else 26, 18)



def page_search(parent: QWidget, prompt: str) -> QLineEdit:
    """Scope the standard Find shortcut to this page, including its children."""
    field = QLineEdit()
    field.setObjectName("pageSearch")
    field.setAccessibleName(prompt)
    field.setPlaceholderText(prompt)
    field.setClearButtonEnabled(True)
    field.addAction(workspace_icon("search"), QLineEdit.LeadingPosition)
    shortcut = QShortcut(QKeySequence.Find, parent)
    shortcut.setContext(Qt.WidgetWithChildrenShortcut)
    shortcut.activated.connect(field.setFocus)
    shortcut.activated.connect(field.selectAll)
    return field


def view_switch(icon: str, label: str, hint: str) -> QPushButton:
    button = QPushButton(workspace_icon(icon), label)
    button.setObjectName("viewSwitch")
    button.setCheckable(True)
    button.setToolTip(hint)
    button.setCursor(Qt.PointingHandCursor)
    return button


class EmptyPanel(QWidget):
    def __init__(self, icon, reset_label, reset):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.addStretch()
        symbol = QLabel()
        symbol.setPixmap(workspace_icon(icon).pixmap(32, 32, QIcon.Normal, QIcon.On))
        self.title = QLabel()
        self.title.setObjectName("emptyHeading")
        self.caption = QLabel()
        self.caption.setObjectName("emptyCaption")
        self.caption.setWordWrap(True)
        for label in (symbol, self.title, self.caption):
            label.setTextFormat(Qt.PlainText)
            label.setAlignment(Qt.AlignCenter)
            layout.addWidget(label)
        self.reset = QPushButton(reset_label)
        self.reset.clicked.connect(reset)
        layout.addWidget(self.reset, 0, Qt.AlignHCenter)
        layout.addStretch()
