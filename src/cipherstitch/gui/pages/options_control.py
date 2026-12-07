"""A page's Options: the line of tokens in its form, a popover for one option and the sheet
with every option over the window. The page owns one widget per option row, whose home is
the sheet; a token's popover borrows it and gives it back on closing, so each option keeps
one widget, one state and the page's signal connections (widgets/options.py)."""

import functools
from collections.abc import Callable, Mapping, Sequence

from PySide6.QtCore import QObject, QTimer, Signal
from PySide6.QtWidgets import QWidget

from cipherstitch.gui.widgets.options import OptionPopover, OptionsLine, OptionsSheet, Token


class OptionsControl(QObject):
    """Emits ``sheet_shown(True)`` before the sheet opens and ``sheet_shown(False)`` once it
    has closed, for the window to cover itself meanwhile (``MainWindow._set_covered``). The
    window makes the sheet a child of its root, over the header too."""

    sheet_shown = Signal(bool)

    def __init__(self, page: QWidget, subtitle: Callable[[], str]) -> None:
        super().__init__(page)
        self.line = OptionsLine()
        self.sheet = OptionsSheet(page)
        self.popover = OptionPopover(page)
        self._subtitle = subtitle
        self._rows: dict[str, QWidget] = {}
        self._notes: dict[str, str] = {}
        self._open: str | None = None  # the token whose popover was opened last
        self.line.token_clicked.connect(self._open_popover)
        self.line.all_requested.connect(lambda: self.open_sheet(self.line.all_options))
        self.popover.all_requested.connect(self._open_sheet_from_popover)
        self.sheet.closed.connect(lambda _result: self.sheet_shown.emit(False))

    def add_row(self, option_id: str, text: str, row: QWidget) -> None:
        """``row`` in the sheet under ``text``: the token ``option_id``'s popover borrows it."""
        self.sheet.add_row(option_id, text, row)
        self._rows[option_id] = row

    def show_tokens(self, tokens: Sequence[Token], notes: Mapping[str, str]) -> None:
        """Show ``tokens``, and in the sheet the rows of those tokens only. ``notes`` are the
        popovers' lines on what each option does."""
        shown = {token.id for token in tokens}

        if self.popover.isVisible() and self._open not in shown:
            self.popover.close()

        self.line.set_tokens(tokens)
        self._notes = dict(notes)

        for option_id in self._rows:
            self.sheet.set_row_visible(option_id, option_id in shown)

        if self.popover.isVisible() and self._open is not None:
            note = self._notes.get(self._open, "")
            self.popover.note.setText(note)
            self.popover.note.setVisible(bool(note))

        if self.sheet.isVisible():
            self.sheet.subtitle.setText(self._subtitle())

    def open_sheet(self, opener: QWidget | None) -> None:
        """Every option over the window; closing gives the focus back to ``opener``."""
        self.close_popover()
        self.sheet_shown.emit(True)
        self.sheet.show_for(self._subtitle(), opener)

    def close_popover(self) -> str | None:
        """Close the open popover, its row going home; the id of its token, if one was open."""
        if not self.popover.isVisible():
            return None

        self.popover.close()

        return self._open

    def show_again(self, option_id: str) -> None:
        """Open the popover of ``option_id`` again, soon, for what its row now says (a file it
        refused): a file dialog started from that popover closed it (``leaving_no_trace``), so
        the row is back in the closed sheet, where nobody would see it. Nothing happens while
        the sheet shows the row, another popover is open, or the page is working."""
        QTimer.singleShot(0, self, functools.partial(self._open_again, option_id))

    def close(self) -> None:
        """Close the popover and the sheet: the page starts working, or the mode or the page
        changes."""
        self.close_popover()
        self.sheet.dismiss()

    def _open_popover(self, token_id: str) -> None:
        token = next(token for token in self.line.tokens() if token.id == token_id)
        anchor = self.line.button(token_id)
        self._open = token_id
        note = self._notes.get(token_id, "")
        self.popover.open_for(anchor, token.icon, token.title, note, self._rows.get(token_id))

    def _open_again(self, option_id: str) -> None:
        is_shown = option_id in {token.id for token in self.line.tokens()}
        is_usable = self.line.isVisible() and self.line.isEnabled()
        is_covered = self.popover.isVisible() or self.sheet.isVisible()

        if self._open == option_id and is_shown and is_usable and not is_covered:
            self._open_popover(option_id)

    def _open_sheet_from_popover(self) -> None:
        """From the popover's *All options…*: its token takes the focus back afterwards."""
        opened = self._open
        tokens = {token.id for token in self.line.tokens()}
        anchor = self.line.button(opened) if opened is not None and opened in tokens else None
        self.open_sheet(anchor if anchor is not None else self.line.all_options)
