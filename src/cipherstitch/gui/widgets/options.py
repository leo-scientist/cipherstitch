"""Options beyond the form's steps: one line of tokens that shows each option's value, a
popover for one option, and a sheet with every option.

The page owns one widget per option row (method, cipher, keyfile, parameters, save). Its home
is the :class:`OptionsSheet`; a popover borrows it and gives it back on closing, so each option
has one widget, one state and one set of signal connections."""

import itertools
from collections.abc import Sequence
from dataclasses import dataclass

import shiboken6
from PySide6.QtCore import QPoint, QRect, QSize, Qt, Signal
from PySide6.QtGui import QGuiApplication, QHideEvent, QMouseEvent, QPaintEvent
from PySide6.QtWidgets import (
    QBoxLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from cipherstitch.gui import theme
from cipherstitch.gui.widgets.common import (
    icon_button,
    icon_label,
    label,
    plain_label,
    plain_tooltip,
    set_icon,
)
from cipherstitch.gui.widgets.flow_layout import FlowLayout
from cipherstitch.gui.widgets.picker import paint_popover, popover_position
from cipherstitch.gui.widgets.sheet import Sheet

ALL_OPTIONS = "All options…"
FOOTNOTE = "These last until you close the window. CipherStitch keeps no settings."
_LINE_ICON_SIZE = 17
_TOKEN_SPACING = 6
_MAX_TOKEN_TEXT = 240  # px: a long output name is cut in the middle, its suffix kept
_TOKEN_ICON_SIZE = 12
_POPOVER_WIDTH = 340
_MAX_POPOVER_WIDTH = 480  # a row that wants more room (a profile's long name) is cut instead
_POPOVER_MARGIN = 14
_ROW_SLACK = 4  # a styled frame's border in a row (a chip's), which its size hint leaves out
_POPOVER_GAP = 8  # from the token, as the design has it
_TITLE_ICON_SIZE = 16
_FOOTER_SPACING = 8
_SHEET_LABEL_WIDTH = 110
_SHEET_COLUMN_GAP = 12
_SHEET_ROW_GAP = 14


@dataclass(frozen=True, slots=True)
class Token:
    """An option's current value on the Options line: ``label`` is the value, ``title`` the
    option's name, the popover's title and the token's tooltip."""

    id: str
    icon: str
    label: str
    title: str
    is_warning: bool = False


class OptionsLine(QFrame):
    """The sliders icon, the tokens (wrapping onto more lines when they need to) and *All
    options…*. Emits ``token_clicked(token id)`` and ``all_requested()``."""

    token_clicked = Signal(str)
    all_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("optionsLine")
        self._tokens: tuple[Token, ...] = ()
        self._buttons: dict[str, QPushButton] = {}
        self._flow = FlowLayout(spacing=_TOKEN_SPACING)
        tokens = QWidget()
        tokens.setLayout(self._flow)
        self.all_options = QPushButton(ALL_OPTIONS)
        self.all_options.setProperty("variant", "link")
        self.all_options.clicked.connect(self.all_requested)

        row = QHBoxLayout(self)
        row.setContentsMargins(12, 8, 8, 8)
        row.setSpacing(10)
        row.addWidget(icon_label("sliders-horizontal", theme.NEUTRAL_400, _LINE_ICON_SIZE))
        row.addWidget(tokens, 1)
        row.addWidget(self.all_options)

    def tokens(self) -> tuple[Token, ...]:
        return self._tokens

    def button(self, token_id: str) -> QPushButton:
        return self._buttons[token_id]

    def set_tokens(self, tokens: Sequence[Token]) -> None:
        """Show ``tokens`` in their order. A token keeps its button while its id is shown, so
        an open popover or sheet keeps its anchor as values come and go."""
        shown = tuple(tokens)

        if [token.id for token in shown] != [token.id for token in self._tokens]:
            self._rearrange([token.id for token in shown])

        for token in shown:
            self._show(token)

        self._tokens = shown

    def _rearrange(self, ids: list[str]) -> None:
        """The buttons of ``ids`` in that order: kept ones moved, new ones made, the others
        deleted."""
        for token_id, button in self._buttons.items():
            self._flow.removeWidget(button)

            if token_id not in ids:
                button.hide()
                button.deleteLater()

        kept = self._buttons
        self._buttons = {
            token_id: kept[token_id] if token_id in kept else self._new_button(token_id)
            for token_id in ids
        }

        for button in self._buttons.values():
            self._flow.addWidget(button)

        # Tab goes along the line: a token added later would come last in the window's chain.
        for first, second in itertools.pairwise([*self._buttons.values(), self.all_options]):
            QWidget.setTabOrder(first, second)

    def _new_button(self, token_id: str) -> QPushButton:
        button = QPushButton()
        button.setProperty("role", "token")
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.setIconSize(QSize(_TOKEN_ICON_SIZE, _TOKEN_ICON_SIZE))
        button.clicked.connect(lambda: self.token_clicked.emit(token_id))

        return button

    def _show(self, token: Token) -> None:
        button = self._buttons[token.id]
        button.ensurePolished()  # the stylesheet's font, which the text is cut for
        metrics = button.fontMetrics()
        text = metrics.elidedText(token.label, Qt.TextElideMode.ElideMiddle, _MAX_TOKEN_TEXT)
        button.setText(text.replace("&", "&&"))  # a file name's "&" makes no shortcut
        color = theme.ACCENT_300 if token.is_warning else theme.TEXT
        button.setIcon(theme.icon(token.icon, color))
        button.setToolTip(plain_tooltip(token.title))
        button.setAccessibleName(f"{token.title}: {token.label}")  # whole, as it was cut

        if bool(button.property("warn")) != token.is_warning:
            theme.set_property(button, "warn", token.is_warning)


@dataclass(frozen=True, slots=True)
class _Home:
    """Where a borrowed row goes back to."""

    layout: QBoxLayout
    index: int
    stretch: int
    alignment: Qt.AlignmentFlag
    is_hidden: bool


class OptionPopover(QFrame):
    """One option over the form, next to its token: a title row, the option's row widget, a
    note and *All options…* (``all_requested()``, emitted once the popover has closed).

    :meth:`open_for` borrows the row from the box layout it sits in (its home, a slot of the
    :class:`OptionsSheet`); Esc, a click outside, the close button or :meth:`close` give it
    back there and put the focus back on the token."""

    all_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent, Qt.WindowType.Popup | Qt.WindowType.FramelessWindowHint)
        self.setObjectName("optionPopover")
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setFixedWidth(_POPOVER_WIDTH)
        self._anchor: QWidget | None = None
        self._row: QWidget | None = None
        self._home: _Home | None = None
        self.icon = icon_label("sliders-horizontal", theme.ACCENT, _TITLE_ICON_SIZE)
        self.title = plain_label(role="popoverTitle")
        self.close_button = icon_button("x", self.hide, "Close")
        self.close_button.setObjectName("popoverClose")
        self.note = plain_label(role="muted", wrap=True)
        self.all_options = QPushButton(ALL_OPTIONS)
        self.all_options.setProperty("variant", "link")
        self.all_options.clicked.connect(self._request_all)
        self._row_layout = QVBoxLayout()
        self._row_layout.setContentsMargins(0, 0, 0, 0)
        rule = QFrame()
        rule.setObjectName("popoverRule")

        title_row = QHBoxLayout()
        title_row.setSpacing(8)
        title_row.addWidget(self.icon)
        title_row.addWidget(self.title, 1)
        title_row.addWidget(self.close_button)
        link_row = QHBoxLayout()
        link_row.addStretch(1)
        link_row.addWidget(self.all_options)
        footer = QVBoxLayout()
        footer.setSpacing(_FOOTER_SPACING)
        footer.addWidget(rule)
        footer.addLayout(link_row)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(*(_POPOVER_MARGIN,) * 4)
        layout.setSpacing(10)
        layout.addLayout(title_row)
        layout.addLayout(self._row_layout)
        layout.addWidget(self.note)
        layout.addLayout(footer)

    def anchor(self) -> QWidget | None:
        return self._anchor

    def row(self) -> QWidget | None:
        return self._row

    def open_for(
        self, anchor: QWidget, icon: str, title: str, note: str, row: QWidget | None = None
    ) -> None:
        """Open next to ``anchor`` (a token) with ``row`` moved in, or the note alone."""
        if self.isVisible():
            self.close()

        if row is not None:
            self._borrow(row)

        # As wide as the design's popover, or as the row wants (the Parameters row's buttons)
        wanted = 0 if row is None else row.sizeHint().width() + 2 * _POPOVER_MARGIN + _ROW_SLACK
        self.setFixedWidth(min(max(_POPOVER_WIDTH, wanted), _MAX_POPOVER_WIDTH))
        set_icon(self.icon, icon, theme.ACCENT, _TITLE_ICON_SIZE)
        self.title.setText(title)
        self.setAccessibleName(title)
        self.note.setText(note)
        self.note.setVisible(bool(note))
        self._anchor = anchor
        theme.set_property(anchor, "open", True)
        self.adjustSize()
        self.move(self._position(anchor))
        self.show()
        target = _first_focusable(self._row) if self._row is not None else None
        (target or self.all_options).setFocus(Qt.FocusReason.PopupFocusReason)

    def paintEvent(self, event: QPaintEvent) -> None:  # noqa: N802 (Qt override)
        paint_popover(self)

    def mousePressEvent(self, event: QMouseEvent) -> None:  # noqa: N802 (Qt override)
        """A press outside closes the popover. A press on its own token must not open it
        again: Qt would hand that press on to the token once the popup has closed."""
        anchor = self._anchor
        point = event.globalPosition().toPoint()

        if anchor is not None and anchor.rect().contains(anchor.mapFromGlobal(point)):
            self.setAttribute(Qt.WidgetAttribute.WA_NoMouseReplay, True)

        super().mousePressEvent(event)

    def hideEvent(self, event: QHideEvent) -> None:  # noqa: N802 (Qt override)
        super().hideEvent(event)
        self._give_back()
        anchor, self._anchor = self._anchor, None

        if anchor is not None and shiboken6.isValid(anchor):  # its token may be gone meanwhile
            theme.set_property(anchor, "open", False)
            anchor.setFocus(Qt.FocusReason.PopupFocusReason)

    def _borrow(self, row: QWidget) -> None:
        parent = row.parentWidget()
        home = parent.layout() if parent is not None else None
        index = home.indexOf(row) if isinstance(home, QBoxLayout) else -1

        if not isinstance(home, QBoxLayout) or index < 0:
            raise TypeError("An option row must sit in a box layout, its home in the sheet")

        item = home.itemAt(index)
        alignment = item.alignment() if item is not None else Qt.AlignmentFlag(0)
        # Hidden on purpose, not only since it was moved: Qt shows a moved widget later.
        is_hidden = row.isHidden() and row.testAttribute(
            Qt.WidgetAttribute.WA_WState_ExplicitShowHide
        )
        self._home = _Home(home, index, home.stretch(index), alignment, is_hidden)
        self._row = row
        home.removeWidget(row)
        self._row_layout.addWidget(row)
        row.show()

    def _give_back(self) -> None:
        row, home = self._row, self._home
        self._row = self._home = None

        if row is None or home is None:
            return

        self._row_layout.removeWidget(row)
        home.layout.insertWidget(home.index, row, home.stretch, home.alignment)
        row.setHidden(home.is_hidden)

    def _position(self, anchor: QWidget) -> QPoint:
        """Above the token when there is room, lined up with its left edge, or with its right
        edge for a token in the window's right half, so the popover stays over the window."""
        size = self.size()
        field = QRect(anchor.mapToGlobal(QPoint(0, 0)), anchor.size())
        window = anchor.window()

        if field.center().x() > window.mapToGlobal(window.rect().center()).x():
            left = field.right() + 1 - size.width()
            field = QRect(left, field.top(), size.width(), field.height())

        screen = QGuiApplication.screenAt(field.center()) or self.screen()

        return popover_position(
            field, size, screen.availableGeometry(), prefers_above=True, gap=_POPOVER_GAP
        )

    def _request_all(self) -> None:
        self.close()
        self.all_requested.emit()


def _first_focusable(row: QWidget) -> QWidget | None:
    """The first control in ``row`` that Tab would reach, for the keyboard."""
    widget: QWidget | None = row

    while widget is not None and (widget is row or row.isAncestorOf(widget)):
        takes_tab = bool(widget.focusPolicy() & Qt.FocusPolicy.TabFocus)

        if takes_tab and widget.isEnabled() and widget.isVisible():
            return widget

        widget = widget.nextInFocusChain()

    return None


class OptionsSheet(Sheet):
    """Every option of a page, one row each, over the window. A row's slot is its home, which
    :class:`OptionPopover` borrows it from."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__("sliders-horizontal", "Options", parent)
        self.setObjectName("optionsSheet")
        self._rows: dict[str, tuple[QLabel, QWidget]] = {}
        self._grid = QGridLayout()
        self._grid.setContentsMargins(0, 0, 0, 0)
        self._grid.setHorizontalSpacing(_SHEET_COLUMN_GAP)
        self._grid.setVerticalSpacing(_SHEET_ROW_GAP)
        self._grid.setColumnMinimumWidth(0, _SHEET_LABEL_WIDTH)
        self._grid.setColumnStretch(1, 1)
        self.footnote = label(FOOTNOTE, "muted", wrap=True)

        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(28, 18, 28, 28)
        content_layout.setSpacing(14)
        content_layout.addLayout(self._grid)
        content_layout.addWidget(self.footnote)
        content_layout.addStretch(1)
        scroll = QScrollArea()
        scroll.setObjectName("optionRows")
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setFocusPolicy(Qt.FocusPolicy.NoFocus)  # Tab goes from row to row
        scroll.setWidget(content)

        header = QWidget()
        header_layout = QVBoxLayout(header)
        header_layout.setContentsMargins(24, 18, 24, 14)
        header_layout.addLayout(self.header_row())
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(header)
        layout.addWidget(scroll, 1)

    def add_row(self, option_id: str, text: str, row: QWidget) -> None:
        """``row`` under its label ``text``, in a slot of its own: its home."""
        slot = QWidget()
        slot_layout = QVBoxLayout(slot)
        slot_layout.setContentsMargins(0, 0, 0, 0)
        slot_layout.addWidget(row)
        row_label = label(text, "rowLabel")
        row_label.setFixedWidth(_SHEET_LABEL_WIDTH)
        line = self._grid.rowCount()
        self._grid.addWidget(row_label, line, 0, Qt.AlignmentFlag.AlignTop)
        self._grid.addWidget(slot, line, 1)
        self._rows[option_id] = (row_label, slot)

    def set_row_visible(self, option_id: str, is_visible: bool) -> None:
        for widget in self._rows[option_id]:
            widget.setVisible(is_visible)

    def is_row_visible(self, option_id: str) -> bool:
        return not self._rows[option_id][1].isHidden()

    def show_for(self, subtitle: str, opener: QWidget | None = None) -> None:
        """Open over the parent, e.g. ``harbour.png → harbour-2.png``; closing gives the focus
        back to ``opener``. Esc reaches the sheet from Done, where the focus starts."""
        self.subtitle.setText(subtitle)
        self._cover(opener)
        self.done.setFocus(Qt.FocusReason.OtherFocusReason)
