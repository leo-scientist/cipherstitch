"""The one choice that changes a form, as cards side by side: each an icon, a title and a
line on what it means. They behave as radio buttons: Tab reaches the checked card, the arrow
keys move the choice."""

from collections.abc import Sequence
from dataclasses import dataclass

from PySide6.QtCore import QEvent, QObject, Qt, Signal
from PySide6.QtGui import QKeyEvent
from PySide6.QtWidgets import QButtonGroup, QHBoxLayout, QPushButton, QVBoxLayout, QWidget

from cipherstitch.gui import theme
from cipherstitch.gui.widgets.common import (
    CardButton,
    icon_label,
    plain_label,
    set_icon,
    transparent_for_mouse,
)

_ICON_SIZE = 20
_STEPS = {
    Qt.Key.Key_Left: -1,
    Qt.Key.Key_Up: -1,
    Qt.Key.Key_Right: 1,
    Qt.Key.Key_Down: 1,
}


@dataclass(frozen=True, slots=True)
class Choice:
    id: str
    icon: str
    title: str
    subline: str


class _Card(CardButton):
    def __init__(self, choice: Choice) -> None:
        super().__init__()
        self.choice = choice
        self.setProperty("choice", True)
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAccessibleName(choice.title)  # the button's own text is empty
        self.setAccessibleDescription(choice.subline)
        self._icon = transparent_for_mouse(icon_label(choice.icon, theme.NEUTRAL_400, _ICON_SIZE))
        self.title = transparent_for_mouse(plain_label(choice.title, "choiceTitle"))
        self.subline = transparent_for_mouse(plain_label(choice.subline, "caption"))

        text = QVBoxLayout()
        text.setSpacing(1)
        text.addWidget(self.title)
        text.addWidget(self.subline)
        row = QHBoxLayout(self)
        row.setContentsMargins(12, 10, 12, 10)
        row.setSpacing(10)
        row.addWidget(self._icon)
        row.addLayout(text, 1)
        self.toggled.connect(self._show_state)
        self._show_state(False)

    def _show_state(self, is_checked: bool) -> None:
        color = theme.ACCENT if is_checked else theme.NEUTRAL_400
        set_icon(self._icon, self.choice.icon, color, _ICON_SIZE)
        theme.set_property(self.title, "checked", is_checked)
        # Like a radio group: Tab stops at the checked card only.
        policy = Qt.FocusPolicy.StrongFocus if is_checked else Qt.FocusPolicy.ClickFocus
        self.setFocusPolicy(policy)


class ChoiceCards(QWidget):
    """The first choice starts checked; emits ``changed(choice id)`` when another is."""

    changed = Signal(str)

    def __init__(self, choices: Sequence[Choice], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._group = QButtonGroup(self, exclusive=True)
        self._cards: dict[str, _Card] = {}
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(8)

        for choice in choices:
            card = _Card(choice)
            card.toggled.connect(lambda checked, value=choice.id: self._on_toggled(value, checked))
            card.installEventFilter(self)
            self._group.addButton(card)
            self._cards[choice.id] = card
            row.addWidget(card, 1)

        self._cards[choices[0].id].setChecked(True)

    def value(self) -> str:
        return next(value for value, card in self._cards.items() if card.isChecked())

    def set_value(self, value: str) -> None:
        self._cards[value].setChecked(True)

    def button(self, value: str) -> QPushButton:
        return self._cards[value]

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:  # noqa: N802 (Qt override)
        if (
            event.type() == QEvent.Type.KeyPress
            and isinstance(event, QKeyEvent)
            and isinstance(watched, _Card)
            and event.key() in _STEPS
        ):
            self._move(watched, _STEPS[Qt.Key(event.key())])

            return True

        return super().eventFilter(watched, event)

    def _move(self, card: _Card, step: int) -> None:
        values = list(self._cards)
        target = self._cards[values[(values.index(card.choice.id) + step) % len(values)]]
        target.setChecked(True)
        target.setFocus(Qt.FocusReason.TabFocusReason)

    def _on_toggled(self, value: str, is_checked: bool) -> None:
        if is_checked:
            self.changed.emit(value)
