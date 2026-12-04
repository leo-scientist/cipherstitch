"""The empty state of a file step: a dashed card that says what to drop and opens the
chooser on a click. Drops go through the window's overlay, as for the rest of the page."""

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QVBoxLayout, QWidget

from cipherstitch.gui import theme
from cipherstitch.gui.widgets.common import (
    CardButton,
    icon_label,
    plain_label,
    transparent_for_mouse,
)

_ICON_SIZE = 22
_MIN_HEIGHT = 56


class DropCard(CardButton):
    """``clicked`` is the page's to connect to its file dialog."""

    def __init__(self, icon: str, title: str, subtitle: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("dropCard")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumHeight(_MIN_HEIGHT)
        self.setAccessibleName(title)  # the button's own text is empty
        self.setAccessibleDescription(subtitle)
        self.symbol = transparent_for_mouse(icon_label(icon, theme.ACCENT, _ICON_SIZE))
        self.title = transparent_for_mouse(plain_label(title))
        self.subtitle = transparent_for_mouse(plain_label(subtitle, "muted"))

        text = QVBoxLayout()
        text.setSpacing(2)
        text.addWidget(self.title)
        text.addWidget(self.subtitle)
        row = QHBoxLayout(self)
        row.setContentsMargins(16, 8, 16, 8)
        row.setSpacing(12)
        row.addWidget(self.symbol)
        row.addLayout(text, 1)
