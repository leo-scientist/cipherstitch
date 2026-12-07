"""File chip: an icon, a file name, a muted meta line and a "Change…" or remove button, or
none."""

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QKeyEvent, QMouseEvent
from PySide6.QtWidgets import QFrame, QHBoxLayout, QPushButton, QVBoxLayout, QWidget

from cipherstitch.gui import theme
from cipherstitch.gui.widgets.common import (
    ElidedLabel,
    icon_button,
    icon_label,
    plain_label,
    set_icon,
)

_LARGE_ICON = 22
_SMALL_ICON = 18
_COMPACT_HEIGHT = 36
_ACTIVATE_KEYS = (Qt.Key.Key_Space, Qt.Key.Key_Return, Qt.Key.Key_Enter)


class FileChip(QFrame):
    """Two-line chip with "Change…" (``change_requested``), or with a remove button that says
    ``remove_text`` (``remove_requested``), or a compact one-line chip that is itself
    clickable. ``elides_meta`` cuts a two-line chip's meta line where it doesn't fit, for one
    that names a folder, rather than widen the form."""

    change_requested = Signal()
    remove_requested = Signal()

    def __init__(
        self,
        *,
        compact: bool = False,
        remove_text: str | None = None,
        elides_meta: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("fileChip")
        self._compact = compact
        self._icon_size = _SMALL_ICON if compact else _LARGE_ICON
        self.icon = icon_label("file", theme.ACCENT, self._icon_size)
        self.title = plain_label()  # a file name
        # Its description, or why it can't be read
        self.meta = ElidedLabel("muted") if elides_meta else plain_label(role="muted")
        self.button: QPushButton | None = None

        row = QHBoxLayout(self)
        row.setSpacing(10 if compact else 12)
        row.addWidget(self.icon)

        if compact:
            self.setMinimumHeight(_COMPACT_HEIGHT)
            self.setProperty("clickable", True)
            self.setCursor(Qt.CursorShape.PointingHandCursor)
            self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)  # a button, for the keyboard too
            row.setContentsMargins(10, 0, 10, 0)
            row.addWidget(self.title, 1)
            row.addWidget(self.meta)

            return

        row.setContentsMargins(12, 8, 8, 8)
        text = QVBoxLayout()
        text.setSpacing(0)
        text.addWidget(self.title)
        text.addWidget(self.meta)
        row.addLayout(text, 1)

        if remove_text is None:
            self.button = QPushButton("Change…")
            self.button.clicked.connect(self.change_requested)
        else:
            self.button = icon_button("x", self.remove_requested.emit, remove_text)
            self.button.setObjectName("chipRemove")

        row.addWidget(self.button)

    def set_file(self, icon_name: str, title: str, meta: str) -> None:
        set_icon(self.icon, icon_name, theme.ACCENT, self._icon_size)
        self.title.setText(title)
        self.meta.setText(meta)

    def mousePressEvent(self, event: QMouseEvent) -> None:  # noqa: N802 (Qt override)
        if self._compact and event.button() == Qt.MouseButton.LeftButton:
            self.change_requested.emit()

            return

        super().mousePressEvent(event)

    def keyPressEvent(self, event: QKeyEvent) -> None:  # noqa: N802 (Qt override)
        if self._compact and event.key() in _ACTIVATE_KEYS:
            self.change_requested.emit()

            return

        super().keyPressEvent(event)
