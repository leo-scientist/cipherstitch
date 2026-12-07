"""Segmented control: an exclusive group of checkable buttons in a ``QFrame#seg``."""

from collections.abc import Iterable, Mapping, Sequence

from PySide6.QtCore import Signal
from PySide6.QtGui import QIcon, QResizeEvent
from PySide6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QWidget,
)

from cipherstitch.gui import theme
from cipherstitch.gui.widgets.common import tag, transparent_for_mouse

_PADDING = 12  # a segment's side padding in the qss (QFrame#seg QPushButton)
_TAG_GAP = 6


def _icon(name: str) -> QIcon:
    """The segment's icon, accent when checked, greyed out with the segment's text."""
    icon = theme.icon(name, theme.TEXT, theme.ACCENT)
    disabled = theme.pixmap(name, theme.BORDER_STRONG)  # the qss's disabled segment colour

    for state in (QIcon.State.Off, QIcon.State.On):
        icon.addPixmap(disabled, QIcon.Mode.Disabled, state)

    return icon


class _Segment(QPushButton):
    """A segment, with an optional tag after its label (*Experimental*). The style lays out
    the label and the icon, so the tag sits in room the segment's right padding makes."""

    def __init__(self, text: str, tag_text: str | None) -> None:
        super().__init__(text)
        self.tag: QLabel | None = None

        if tag_text is None:
            return

        self.tag = transparent_for_mouse(tag(tag_text, "experimental"))
        self.tag.setParent(self)
        self.tag.ensurePolished()
        room = _PADDING + _TAG_GAP + self.tag.sizeHint().width()
        self.setStyleSheet(f"QPushButton {{ padding-right: {room}px; }}")

    def resizeEvent(self, event: QResizeEvent) -> None:  # noqa: N802 (Qt override)
        super().resizeEvent(event)

        if self.tag is not None:
            size = self.tag.sizeHint()
            left = self.width() - _PADDING - size.width()
            top = (self.height() - size.height()) // 2
            self.tag.setGeometry(left, top, size.width(), size.height())


class SegmentedControl(QFrame):
    """``options`` are ``(value, label, phosphor icon name)``, an empty name for no icon;
    ``tags`` maps a value to a tag shown after its label. Emits ``changed(value)``."""

    changed = Signal(str)

    def __init__(
        self,
        options: Sequence[tuple[str, str, str]],
        parent: QWidget | None = None,
        *,
        tags: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("seg")
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self._group = QButtonGroup(self, exclusive=True)
        self._buttons: dict[str, QPushButton] = {}
        tags = tags or {}

        for value, text, icon_name in options:
            button = _Segment(text, tags.get(value))
            button.setCheckable(True)

            if icon_name:
                button.setIcon(_icon(icon_name))

            button.toggled.connect(lambda checked, v=value: self._on_toggled(v, checked))
            self._group.addButton(button)
            self._buttons[value] = button
            layout.addWidget(button)

        self._buttons[options[0][0]].setChecked(True)
        self.set_shown(self._buttons)

    def _on_toggled(self, value: str, checked: bool) -> None:
        if checked:
            self.changed.emit(value)

    def value(self) -> str:
        return next(value for value, button in self._buttons.items() if button.isChecked())

    def set_value(self, value: str) -> None:
        self._buttons[value].setChecked(True)

    def button(self, value: str) -> QPushButton:
        return self._buttons[value]

    def set_shown(self, values: Iterable[str]) -> None:
        """Show only the options in ``values``, which must include the checked one."""
        wanted = set(values)
        shown = [value for value in self._buttons if value in wanted]
        last = len(shown) - 1

        for value, button in self._buttons.items():
            button.setVisible(value in shown)

        for index, value in enumerate(shown):
            position = "first" if index == 0 else "last" if index == last else "mid"
            theme.set_property(self._buttons[value], "segPos", position)
