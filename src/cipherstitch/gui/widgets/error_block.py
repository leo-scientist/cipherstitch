"""An error in one bordered block under a form's inputs: a title with an icon, then short
lines on what to check. Hidden while there is no error."""

from collections.abc import Sequence

from PySide6.QtCore import Qt
from PySide6.QtGui import QResizeEvent
from PySide6.QtWidgets import QFrame, QHBoxLayout, QVBoxLayout, QWidget

from cipherstitch.gui import theme
from cipherstitch.gui.widgets.common import clear_layout, icon_label, plain_label

_ICON_SIZE = 16
_ICON_GAP = 8
_HINT_INDENT = _ICON_SIZE + _ICON_GAP  # the hints line up with the title's text


class ErrorBlock(QFrame):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("errorBlock")
        self._hints: tuple[str, ...] = ()
        self.icon = icon_label("x-circle", theme.ACCENT_300, _ICON_SIZE)
        self.title = plain_label(role="errorTitle", wrap=True)  # an error may name a file
        self._hint_lines = QVBoxLayout()
        self._hint_lines.setContentsMargins(_HINT_INDENT, 0, 0, 0)
        self._hint_lines.setSpacing(6)

        title_row = QHBoxLayout()
        title_row.setSpacing(_ICON_GAP)
        title_row.addWidget(self.icon, 0, Qt.AlignmentFlag.AlignTop)
        title_row.addWidget(self.title, 1)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(6)
        layout.addLayout(title_row)
        layout.addLayout(self._hint_lines)
        self.hide()

    def hints(self) -> tuple[str, ...]:
        return self._hints

    def show_error(self, title: str, hints: Sequence[str] = ()) -> None:
        self.title.setText(title)
        self._hints = tuple(hints)
        clear_layout(self._hint_lines)

        for hint in self._hints:
            self._hint_lines.addWidget(plain_label(hint, "muted", wrap=True))

        self.show()
        self._fit_height(self.width())

    def clear(self) -> None:
        self.hide()
        self.title.clear()
        self._hints = ()
        clear_layout(self._hint_lines)

    def resizeEvent(self, event: QResizeEvent) -> None:  # noqa: N802 (Qt override)
        super().resizeEvent(event)
        self._fit_height(event.size().width())

    def _fit_height(self, width: int) -> None:
        """A wrapped label's minimum is one line, which would let the window squeeze the
        form; ask for the height the lines take at ``width`` instead (``WarningList`` does the
        same)."""
        self.setMinimumHeight(max(self.heightForWidth(width), 0))
