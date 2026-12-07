"""A sheet over the window's root: a header row with an icon, a title over a subtitle and
*Done*, then a body of its own (the parameter editor, the Options sheet). Done or Esc closes
it; the window disables what it covers meanwhile (``MainWindow._set_covered``)."""

import shiboken6
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QKeyEvent
from PySide6.QtWidgets import QFrame, QHBoxLayout, QPushButton, QVBoxLayout, QWidget

from cipherstitch.gui import theme
from cipherstitch.gui.widgets.common import icon_label, label, plain_label, set_icon

_ICON_SIZE = 22


class Sheet(QFrame):
    """Emits ``closed(result)`` when Done or Esc closes it, with what :meth:`_result` gives.
    A sheet opened with :meth:`_cover` gives the focus back to its opener after that: the
    window enables the opener again in its ``closed`` slot."""

    closed = Signal(object)

    def __init__(self, icon: str, title: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.symbol = icon_label(icon, theme.ACCENT, _ICON_SIZE)
        self.heading = label(title, "sheetTitle")
        self._opener: QWidget | None = None
        self.subtitle = plain_label(role="muted")  # a file's name, an extension's method
        self.done = QPushButton("Done")
        self.done.setProperty("variant", "primary")
        self.done.clicked.connect(self._close)
        self.hide()

    def header_row(self, *controls: QWidget) -> QHBoxLayout:
        """The icon, the title over the subtitle, ``controls``, then Done."""
        title = QWidget()
        text = QVBoxLayout(title)
        text.setContentsMargins(0, 0, 0, 0)
        text.setSpacing(0)
        text.addWidget(self.heading)
        text.addWidget(self.subtitle)
        top = QHBoxLayout()
        top.setSpacing(12)
        top.addWidget(self.symbol)
        top.addWidget(title, 1)

        for control in controls:
            top.addWidget(control)

        top.addWidget(self.done)

        return top

    def set_heading(self, icon: str, title: str) -> None:
        """A sheet whose title follows what it shows (the Keys sheet's)."""
        set_icon(self.symbol, icon, theme.ACCENT, _ICON_SIZE)
        self.heading.setText(title)

    def keyPressEvent(self, event: QKeyEvent) -> None:  # noqa: N802 (Qt override)
        """Esc closes the sheet: focus is inside it, so the key reaches it from any row."""
        if event.key() == Qt.Key.Key_Escape and self.isVisible():
            self._close()

            return

        super().keyPressEvent(event)

    def dismiss(self) -> None:
        """Close as Done does, if open: the page starts working, say."""
        if self.isVisible():
            self._close()

    def _cover(self, opener: QWidget | None) -> None:
        """Show over the whole parent, ``opener`` taking the focus back on closing."""
        self._opener = opener
        parent = self.parentWidget()

        if parent is not None:
            self.setGeometry(parent.rect())

        self.show()
        self.raise_()

    def _result(self) -> object:
        return None

    def _close(self) -> None:
        self.hide()
        self.closed.emit(self._result())
        opener, self._opener = self._opener, None

        if opener is not None and shiboken6.isValid(opener):  # it may be gone meanwhile
            opener.setFocus(Qt.FocusReason.OtherFocusReason)
