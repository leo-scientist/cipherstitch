"""A numbered step of a page's form: the number in a circle, a check once the step is
answered, the title, an optional muted note and an optional link at the right."""

from collections.abc import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QPushButton, QWidget

from cipherstitch.gui import theme
from cipherstitch.gui.widgets.common import label, plain_label

_CHECK_SIZE = 12


class StepHeader(QWidget):
    def __init__(self, number: int, title: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._number = number
        self._is_done = False
        self._follow: Callable[[], None] | None = None
        self.badge = label(str(number), "stepNumber")
        self.badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.title = plain_label(title, "stepTitle")
        self.note = plain_label(role="muted")  # e.g. the carrier kinds the mode takes
        self.note.hide()
        self.link = QPushButton()
        self.link.setProperty("variant", "link")
        self.link.clicked.connect(self._on_link)
        self.link.hide()

        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(8)
        row.addWidget(self.badge)
        row.addWidget(self.title)
        row.addStretch(1)
        row.addWidget(self.note)
        row.addWidget(self.link)
        self._show_badge()

    def is_done(self) -> bool:
        return self._is_done

    def set_done(self, is_done: bool) -> None:
        if is_done != self._is_done:
            self._is_done = is_done
            self._show_badge()

    def set_note(self, text: str) -> None:
        self.note.setText(text)
        self.note.setVisible(bool(text))

    def set_link(self, text: str, slot: Callable[[], None]) -> None:
        """Show the link with ``text``; a click calls ``slot``, the last one given."""
        self.link.setText(text)
        self._follow = slot
        self.link.show()

    def _on_link(self) -> None:
        if self._follow is not None:
            self._follow()

    def _show_badge(self) -> None:
        if self._is_done:
            self.badge.setPixmap(theme.pixmap("check", theme.ACCENT, _CHECK_SIZE))
        else:
            self.badge.setText(str(self._number))

        state = "done" if self._is_done else "to do"
        self.badge.setAccessibleName(f"Step {self._number}, {state}")
        theme.set_property(self.badge, "done", self._is_done)
