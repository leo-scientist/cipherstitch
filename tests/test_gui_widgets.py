"""The redesign's widgets on their own: step headers, drop and choice cards, the Options line,
its popover and sheet, the Research banner, and the stylesheet and icons they use."""

import itertools
import re
from pathlib import Path

import pytest

pytest.importorskip("PySide6")

import shiboken6
from PySide6.QtCore import QEvent, QPoint, QPointF, QRect, QSize, Qt, qInstallMessageHandler
from PySide6.QtGui import QMouseEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)
from pytestqt.qtbot import QtBot

from cipherstitch.gui import theme
from cipherstitch.gui.widgets.choice_cards import Choice, ChoiceCards
from cipherstitch.gui.widgets.drop_card import DropCard
from cipherstitch.gui.widgets.options import (
    ALL_OPTIONS,
    FOOTNOTE,
    OptionPopover,
    OptionsLine,
    OptionsSheet,
    Token,
)
from cipherstitch.gui.widgets.picker import popover_position
from cipherstitch.gui.widgets.research_banner import RESEARCH_BANNER, ResearchBanner
from cipherstitch.gui.widgets.segmented import SegmentedControl
from cipherstitch.gui.widgets.steps import StepHeader

from .gui_support import isolated_session

NEW_ICONS = (
    "file-plus",
    "file-magnifying-glass",
    "magic-wand",
    "floppy-disk",
    "folder",
    "caret-down",
    "check",
    "x",
    "arrow-right",
)
CHOICES = (
    Choice("password", "lock-key", "Anyone with the password", "You share the password yourself"),
    Choice("key", "key", "One person, by their public key", "No password to share"),
)
TOKENS = (
    Token("method", "eye-slash", "LSB", "Method"),
    Token("cipher", "lock", "No encryption", "Encryption", is_warning=True),
    Token("save", "floppy-disk", "harbour-2.png", "Save as"),
)
NOTE = "The Recommended ciphers are equally safe. Reveal finds the cipher by itself."


@pytest.fixture(autouse=True)
def session(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    isolated_session(monkeypatch, tmp_path)


@pytest.fixture
def host(qtbot: QtBot) -> QWidget:
    """A styled window to put the widgets in, shown and active."""
    app = QApplication.instance()
    assert isinstance(app, QApplication)
    theme.apply(app)
    window = QWidget()
    window.setObjectName("root")
    window.resize(800, 600)
    QVBoxLayout(window)
    qtbot.addWidget(window)

    return window


def _show(qtbot: QtBot, host: QWidget, *widgets: QWidget, top: int = 0) -> None:
    layout = host.layout()
    assert isinstance(layout, QVBoxLayout)
    layout.setContentsMargins(28, top, 28, 0)

    for widget in widgets:
        layout.addWidget(widget)

    layout.addStretch(1)
    host.show()
    host.activateWindow()
    qtbot.waitUntil(host.isActiveWindow)  # waitActive returns at once on the offscreen platform


def _rows(host: QWidget) -> tuple[OptionsSheet, QLineEdit, QPushButton]:
    """A sheet over ``host`` holding two rows: a line edit and a button."""
    sheet = OptionsSheet(host)
    name = QLineEdit("harbour-2.png")
    choose = QPushButton("Open…")
    sheet.add_row("save", "Save as", name)
    sheet.add_row("keyfile", "Keyfile", choose)

    return sheet, name, choose


def _delete_later_now() -> None:
    """Delete what ``deleteLater`` scheduled, as the event loop would."""
    QApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)


def _press(widget: QWidget, point: QPoint) -> None:
    """A left press at ``point`` in ``widget``'s coordinates, sent to it directly."""
    position = QPointF(point)
    global_position = QPointF(widget.mapToGlobal(point))
    event = QMouseEvent(
        QEvent.Type.MouseButtonPress,
        position,
        global_position,
        Qt.MouseButton.LeftButton,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    QApplication.sendEvent(widget, event)


# — step header —


def test_a_step_shows_its_number_until_it_is_done(qtbot: QtBot, host: QWidget) -> None:
    step = StepHeader(2, "Hide it in")
    _show(qtbot, host, step)

    assert step.badge.text() == "2"
    assert step.title.text() == "Hide it in"
    assert step.badge.property("done") is False
    assert step.badge.accessibleName() == "Step 2, to do"

    step.set_done(True)

    assert step.is_done()
    assert step.badge.text() == ""
    assert not step.badge.pixmap().isNull()  # the check
    assert step.badge.property("done") is True
    assert step.badge.accessibleName() == "Step 2, done"

    step.set_done(False)

    assert step.badge.text() == "2"
    assert step.badge.pixmap().isNull()


def test_a_steps_note_and_link_show_once_set(qtbot: QtBot, host: QWidget) -> None:
    step = StepHeader(1, "What to hide")
    _show(qtbot, host, step)
    followed: list[str] = []

    assert step.note.isHidden()
    assert step.link.isHidden()
    assert step.link.property("variant") == "link"

    step.set_note("Photo or audio")
    step.set_link("Type a message instead", lambda: followed.append("text"))
    step.link.click()
    step.set_link("Choose a file instead", lambda: followed.append("file"))
    step.link.click()

    assert step.note.isVisible()
    assert step.link.text() == "Choose a file instead"
    assert followed == ["text", "file"]

    step.set_note("")

    assert step.note.isHidden()


# — drop card —


def test_a_drop_card_says_what_to_drop_and_clicks(qtbot: QtBot, host: QWidget) -> None:
    card = DropCard(
        "file-plus", "Drop a file here, or click to choose", "Any file. Its name is hidden too."
    )
    _show(qtbot, host, card)
    clicks: list[bool] = []
    card.clicked.connect(lambda: clicks.append(True))

    assert card.objectName() == "dropCard"
    assert card.title.text() == "Drop a file here, or click to choose"
    assert card.subtitle.text() == "Any file. Its name is hidden too."
    assert card.accessibleName() == "Drop a file here, or click to choose"
    assert card.accessibleDescription() == "Any file. Its name is hidden too."
    assert card.height() >= 56
    assert card.sizeHint().width() > card.title.sizeHint().width()  # its layout's, not its text's

    QTest.mouseClick(card.title, Qt.MouseButton.LeftButton)  # the labels pass clicks on

    assert clicks == [True]


# — choice cards —


def test_choice_cards_start_on_the_first_and_report_changes(qtbot: QtBot, host: QWidget) -> None:
    cards = ChoiceCards(CHOICES)
    _show(qtbot, host, cards)
    changes: list[str] = []
    cards.changed.connect(changes.append)
    first, second = cards.button("password"), cards.button("key")

    assert cards.value() == "password"
    assert first.property("choice") is True
    assert first.accessibleName() == "Anyone with the password"
    assert first.accessibleDescription() == "You share the password yourself"
    assert first.height() >= first.minimumSizeHint().height() > 40  # two lines and padding
    assert abs(first.width() - second.width()) <= 1

    second.click()
    cards.set_value("key")  # already checked: no change
    cards.set_value("password")

    assert changes == ["key", "password"]


def test_choice_cards_move_with_the_arrow_keys_like_radio_buttons(
    qtbot: QtBot, host: QWidget
) -> None:
    cards = ChoiceCards(CHOICES)
    _show(qtbot, host, cards)
    first, second = cards.button("password"), cards.button("key")
    first.setFocus()

    assert first.focusPolicy() == Qt.FocusPolicy.StrongFocus
    assert second.focusPolicy() == Qt.FocusPolicy.ClickFocus  # Tab stops at the checked one

    QTest.keyClick(first, Qt.Key.Key_Right)

    assert cards.value() == "key"
    assert second.hasFocus()
    assert second.focusPolicy() == Qt.FocusPolicy.StrongFocus
    assert first.focusPolicy() == Qt.FocusPolicy.ClickFocus

    QTest.keyClick(second, Qt.Key.Key_Down)  # past the last: back to the first

    assert cards.value() == "password"
    assert first.hasFocus()

    QTest.keyClick(first, Qt.Key.Key_Up)
    QTest.keyClick(second, Qt.Key.Key_Left)
    QTest.keyClick(first, Qt.Key.Key_A)  # other keys do nothing

    assert cards.value() == "password"


def test_the_focused_choice_card_stands_out(qtbot: QtBot, host: QWidget) -> None:
    cards = ChoiceCards(CHOICES)
    _show(qtbot, host, cards)
    first = cards.button("password")
    first.setFocus()
    qtbot.waitUntil(first.hasFocus)
    focused = first.grab().toImage()
    first.clearFocus()
    qtbot.waitUntil(lambda: not first.hasFocus())

    assert first.grab().toImage() != focused  # :checked already has the accent border


# — Options line —


def test_the_options_line_shows_a_token_per_value(qtbot: QtBot, host: QWidget) -> None:
    line = OptionsLine()
    line.set_tokens(TOKENS)
    _show(qtbot, host, line)
    clicked: list[str] = []
    wanted: list[bool] = []
    line.token_clicked.connect(clicked.append)
    line.all_requested.connect(lambda: wanted.append(True))
    method, cipher = line.button("method"), line.button("cipher")

    assert line.objectName() == "optionsLine"
    assert line.tokens() == TOKENS
    assert [line.button(token.id).text() for token in TOKENS] == list(
        ("LSB", "No encryption", "harbour-2.png")
    )
    assert method.property("role") == "token"
    assert method.toolTip() == "Method"
    assert method.accessibleName() == "Method: LSB"
    assert method.property("warn") in (None, False)
    assert cipher.property("warn") is True
    assert method.font().pixelSize() == 12  # the token rule applies

    cipher.click()
    line.all_options.click()

    assert clicked == ["cipher"]
    assert wanted == [True]


def test_tokens_keep_their_buttons_while_the_ids_stay(qtbot: QtBot, host: QWidget) -> None:
    line = OptionsLine()
    line.set_tokens(TOKENS)
    _show(qtbot, host, line)
    cipher = line.button("cipher")
    calm = Token("cipher", "lock", "AES-256-GCM", "Encryption")

    line.set_tokens((TOKENS[0], calm, TOKENS[2]))

    assert line.button("cipher") is cipher
    assert cipher.text() == "AES-256-GCM"
    assert cipher.property("warn") is False

    method = line.button("method")
    keyfile = Token("keyfile", "key", "No keyfile", "Keyfile")
    line.set_tokens((keyfile, TOKENS[0], calm))  # one new, one gone, the rest moved
    _delete_later_now()
    QApplication.processEvents()  # the layout places them on its next pass

    assert list(line._buttons) == ["keyfile", "method", "cipher"]
    assert line.button("method") is method
    assert line.button("cipher") is cipher
    assert line.button("keyfile").text() == "No keyfile"
    assert line.button("keyfile").x() < method.x() < cipher.x()


def test_an_open_popover_keeps_its_token_as_others_come_and_go(qtbot: QtBot, host: QWidget) -> None:
    line = OptionsLine()
    line.set_tokens(TOKENS)
    _show(qtbot, host, line, top=400)
    cipher = line.button("cipher")
    popover = OptionPopover(host)
    popover.open_for(cipher, "lock", "Encryption", NOTE)
    line.set_tokens(TOKENS[1:])  # the Method token goes, as No encryption drops the Keyfile one
    _delete_later_now()
    popover.hide()

    assert shiboken6.isValid(cipher)
    assert cipher.property("open") is False
    assert host.focusWidget() is cipher


def test_a_popover_or_sheet_outlives_the_widget_that_opened_it(qtbot: QtBot, host: QWidget) -> None:
    line = OptionsLine()
    line.set_tokens(TOKENS)
    opener = QPushButton(ALL_OPTIONS)
    _show(qtbot, host, line, opener, top=400)
    popover = OptionPopover(host)
    popover.open_for(line.button("cipher"), "lock", "Encryption", NOTE)
    line.set_tokens((TOKENS[0], TOKENS[2]))  # its own token goes
    _delete_later_now()
    popover.hide()

    assert popover.anchor() is None

    sheet, _name, _choose = _rows(host)
    closed: list[object] = []
    sheet.closed.connect(closed.append)
    sheet.show_for("harbour.png → harbour-2.png", opener)
    opener.deleteLater()
    _delete_later_now()
    sheet.done.click()

    assert closed == [None]


def test_tab_goes_along_the_line_as_tokens_come_and_go(qtbot: QtBot, host: QWidget) -> None:
    line = OptionsLine()
    line.set_tokens(TOKENS[:1])
    after = QPushButton("Hide")
    _show(qtbot, host, line, after)
    line.set_tokens(TOKENS)  # the new tokens' buttons are made after the button under it
    buttons = [line.button(token.id) for token in TOKENS]

    for first, second in itertools.pairwise([*buttons, line.all_options, after]):
        assert _next_tabbable(first) is second


def _next_tabbable(widget: QWidget) -> QWidget | None:
    """Where Tab goes from ``widget``: the next widget in the chain that takes it."""
    following = widget.nextInFocusChain()

    while following is not None and not following.focusPolicy() & Qt.FocusPolicy.TabFocus:
        following = following.nextInFocusChain()

    return following


def test_long_token_values_are_cut_in_the_middle_and_wrap(qtbot: QtBot, host: QWidget) -> None:
    name = f"{'harbour-at-dawn-' * 8}2.png"
    line = OptionsLine()
    line.set_tokens([*TOKENS[:2], Token("save", "floppy-disk", name, "Save as")])
    _show(qtbot, host, line)
    save = line.button("save")

    assert "…" in save.text()
    assert save.text().endswith("2.png")
    assert save.accessibleName() == f"Save as: {name}"
    assert line.heightForWidth(300) > line.heightForWidth(744)  # the tokens wrap


# — popover —


def test_a_popover_borrows_its_row_and_gives_it_back(qtbot: QtBot, host: QWidget) -> None:
    line = OptionsLine()
    line.set_tokens(TOKENS)
    _show(qtbot, host, line, top=400)
    sheet, name, _choose = _rows(host)
    home = name.parentWidget()
    token = line.button("save")
    popover = OptionPopover(host)
    popover.open_for(token, "floppy-disk", "Save as", NOTE, name)

    assert popover.isVisible()
    assert popover.row() is name
    assert popover.anchor() is token
    assert popover.isAncestorOf(name)
    assert name.isVisible()
    assert popover.title.text() == "Save as"
    assert popover.note.text() == NOTE
    assert token.property("open") is True
    assert QApplication.focusWidget() is name  # the row's first control, for the keyboard

    QTest.keyClick(name, Qt.Key.Key_Escape)

    assert not popover.isVisible()
    assert popover.row() is None
    assert name.parentWidget() is home
    assert not name.isHidden()
    assert token.property("open") is False
    # The window takes the focus back to its focus child once active again.
    assert host.focusWidget() is token
    assert sheet.is_row_visible("save")


def test_the_close_button_and_a_click_outside_close_the_popover(
    qtbot: QtBot, host: QWidget
) -> None:
    line = OptionsLine()
    line.set_tokens(TOKENS)
    _show(qtbot, host, line, top=400)
    _sheet, _name, choose = _rows(host)
    home = choose.parentWidget()
    token = line.button("method")
    popover = OptionPopover(host)
    popover.open_for(token, "eye-slash", "Method", NOTE, choose)

    assert popover.close_button.accessibleName() == "Close"
    assert popover.close_button.toolTip() == "Close"

    popover.close_button.click()

    assert not popover.isVisible()
    assert choose.parentWidget() is home

    popover.open_for(token, "eye-slash", "Method", NOTE, choose)
    _press(popover, QPoint(-20, -20))

    assert not popover.isVisible()
    assert choose.parentWidget() is home
    assert not popover.testAttribute(Qt.WidgetAttribute.WA_NoMouseReplay)


def test_a_press_on_its_own_token_closes_the_popover_for_good(qtbot: QtBot, host: QWidget) -> None:
    line = OptionsLine()
    line.set_tokens(TOKENS)
    _show(qtbot, host, line, top=400)
    token = line.button("method")
    popover = OptionPopover(host)
    popover.open_for(token, "eye-slash", "Method", NOTE)
    _press(popover, popover.mapFromGlobal(token.mapToGlobal(token.rect().center())))

    assert not popover.isVisible()
    # Qt would replay the press on the token, which would open the popover again.
    assert popover.testAttribute(Qt.WidgetAttribute.WA_NoMouseReplay)


def test_a_popover_with_a_note_alone_focuses_all_options(qtbot: QtBot, host: QWidget) -> None:
    line = OptionsLine()
    line.set_tokens(TOKENS)
    _show(qtbot, host, line, top=400)
    popover = OptionPopover(host)
    wanted: list[bool] = []
    popover.all_requested.connect(lambda: wanted.append(popover.isVisible()))
    popover.open_for(line.button("method"), "magic-wand", "Method", "Standard tries every method.")

    assert popover.row() is None
    assert popover.all_options.text() == ALL_OPTIONS
    assert QApplication.focusWidget() is popover.all_options

    popover.all_options.click()

    assert wanted == [False]  # closed first, so its row is home before the sheet opens

    popover.open_for(line.button("method"), "magic-wand", "Method", "")

    assert popover.note.isHidden()


def test_opening_for_another_token_gives_the_first_row_back(qtbot: QtBot, host: QWidget) -> None:
    line = OptionsLine()
    line.set_tokens(TOKENS)
    _show(qtbot, host, line, top=400)
    _sheet, name, choose = _rows(host)
    name_home, choose_home = name.parentWidget(), choose.parentWidget()
    popover = OptionPopover(host)
    popover.open_for(line.button("save"), "floppy-disk", "Save as", NOTE, name)
    popover.open_for(line.button("method"), "key", "Keyfile", NOTE, choose)

    assert name.parentWidget() is name_home
    assert line.button("save").property("open") is False
    assert popover.row() is choose

    popover.hide()

    assert choose.parentWidget() is choose_home


def test_a_row_hidden_at_home_stays_hidden_after_its_popover(qtbot: QtBot, host: QWidget) -> None:
    line = OptionsLine()
    line.set_tokens(TOKENS)
    _show(qtbot, host, line, top=400)
    _sheet, name, _choose = _rows(host)
    name.hide()
    popover = OptionPopover(host)
    popover.open_for(line.button("save"), "floppy-disk", "Save as", NOTE, name)

    assert name.isVisible()

    popover.hide()

    assert name.isHidden()


def test_a_container_row_gives_the_focus_to_its_first_control(qtbot: QtBot, host: QWidget) -> None:
    line = OptionsLine()
    line.set_tokens(TOKENS)
    _show(qtbot, host, line, top=400)
    sheet = OptionsSheet(host)
    keyfile, empty = QWidget(), QWidget()
    controls = QHBoxLayout(keyfile)
    disabled, choose = QPushButton("New…"), QPushButton("Open…")
    disabled.setEnabled(False)
    controls.addWidget(QLabel("No keyfile"))
    controls.addWidget(disabled)
    controls.addWidget(choose)
    QHBoxLayout(empty).addWidget(QLabel("Nothing to change"))
    sheet.add_row("keyfile", "Keyfile", keyfile)
    sheet.add_row("info", "Method", empty)
    popover = OptionPopover(host)
    popover.open_for(line.button("method"), "key", "Keyfile", NOTE, keyfile)

    assert QApplication.focusWidget() is choose

    popover.open_for(line.button("method"), "eye-slash", "Method", NOTE, empty)

    assert QApplication.focusWidget() is popover.all_options


def test_a_row_goes_back_to_its_place_stretch_and_alignment(qtbot: QtBot, host: QWidget) -> None:
    line = OptionsLine()
    line.set_tokens(TOKENS)
    home = QWidget()
    rows = QVBoxLayout(home)
    name = QLineEdit("harbour-2.png")
    rows.addWidget(QLabel("Before"))
    rows.addWidget(name, 2, Qt.AlignmentFlag.AlignRight)
    rows.addWidget(QLabel("After"))
    _show(qtbot, host, home, line, top=200)
    edits: list[str] = []
    name.textEdited.connect(edits.append)
    popover = OptionPopover(host)
    popover.open_for(line.button("save"), "floppy-disk", "Save as", NOTE, name)

    assert rows.indexOf(name) == -1

    popover.hide()
    item = rows.itemAt(1)

    assert rows.indexOf(name) == 1
    assert rows.stretch(1) == 2
    assert item is not None and item.alignment() == Qt.AlignmentFlag.AlignRight

    name.setFocus()
    qtbot.waitUntil(name.hasFocus)
    QTest.keyClicks(name, "x")

    assert edits == ["harbour-2.pngx"]  # its connections came back with it


def test_a_popover_widens_for_a_wide_row_up_to_a_limit(qtbot: QtBot, host: QWidget) -> None:
    line = OptionsLine()
    line.set_tokens(TOKENS)
    _show(qtbot, host, line, top=400)
    sheet = OptionsSheet(host)
    rows = {"narrow": QLineEdit(), "wide": QPushButton("x" * 40), "huge": QPushButton("x" * 400)}

    for option_id, row in rows.items():
        sheet.add_row(option_id, option_id, row)

    popover = OptionPopover(host)
    token = line.button("save")
    widths = {}

    for option_id, row in rows.items():
        popover.open_for(token, "floppy-disk", "Save as", NOTE, row)
        widths[option_id] = popover.width()

    popover.open_for(token, "floppy-disk", "Save as", NOTE)

    assert widths["narrow"] == popover.width() == 340  # the design's
    assert 340 < widths["wide"] < 480
    assert widths["huge"] == 480


def test_a_row_needs_a_box_layout_to_go_back_to(qtbot: QtBot, host: QWidget) -> None:
    line = OptionsLine()
    line.set_tokens(TOKENS)
    _show(qtbot, host, line, top=400)
    loose = QLineEdit(host)
    popover = OptionPopover(host)

    with pytest.raises(TypeError, match="box layout"):
        popover.open_for(line.button("save"), "floppy-disk", "Save as", NOTE, loose)

    assert popover.anchor() is None
    assert loose.parentWidget() is host


def test_a_popover_opens_above_its_token_on_the_tokens_side(qtbot: QtBot, host: QWidget) -> None:
    left, right = QPushButton("LSB"), QPushButton("harbour-2.png")
    row = QWidget()
    buttons = QHBoxLayout(row)
    buttons.addWidget(left)
    buttons.addStretch(1)
    buttons.addWidget(right)
    _show(qtbot, host, row, top=400)
    popover = OptionPopover(host)

    popover.open_for(left, "eye-slash", "Method", NOTE)
    left_top = left.mapToGlobal(QPoint(0, 0))

    assert left_top.y() - (popover.y() + popover.height()) == 8
    assert popover.x() == left_top.x()

    popover.open_for(right, "floppy-disk", "Save as", NOTE)
    right_edge = right.mapToGlobal(QPoint(right.width(), 0)).x()

    assert popover.x() + popover.width() == right_edge


def test_a_popover_opens_below_a_token_near_the_screens_top(qtbot: QtBot, host: QWidget) -> None:
    anchor = QPushButton("LSB")
    _show(qtbot, host, anchor, top=4)
    host.move(0, 0)
    popover = OptionPopover(host)
    popover.open_for(anchor, "eye-slash", "Method", NOTE)

    assert popover.y() > anchor.mapToGlobal(QPoint(0, anchor.height())).y()


@pytest.mark.parametrize(
    ("field", "expected"),
    [
        (QRect(100, 400, 120, 24), QPoint(100, 400 - 6 - 200)),  # room above
        (QRect(100, 100, 120, 24), QPoint(100, 130)),  # none above: below
        (QRect(700, 400, 120, 24), QPoint(500, 194)),  # kept on the screen
    ],
)
def test_popovers_that_prefer_above_open_above(field: QRect, expected: QPoint) -> None:
    screen = QRect(0, 0, 800, 800)

    assert popover_position(field, QSize(300, 200), screen, prefers_above=True) == expected
    assert popover_position(field, QSize(300, 200), screen).y() == field.bottom() + 1 + 6


def test_a_popovers_gap_can_be_set() -> None:
    field, size, screen = QRect(100, 100, 120, 24), QSize(300, 200), QRect(0, 0, 800, 800)

    assert popover_position(field, size, screen, gap=8) == QPoint(100, 132)
    assert popover_position(field, size, screen) == QPoint(100, 130)


# — Options sheet —


def test_the_options_sheet_holds_rows_and_closes_on_done(qtbot: QtBot, host: QWidget) -> None:
    opener = QPushButton(ALL_OPTIONS)
    _show(qtbot, host, opener)
    sheet, name, choose = _rows(host)
    closed: list[object] = []
    sheet.closed.connect(closed.append)
    opener.setFocus()
    sheet.show_for("harbour.png → harbour-2.png", opener)

    assert sheet.isVisible()
    assert sheet.geometry() == host.rect()
    assert sheet.subtitle.text() == "harbour.png → harbour-2.png"
    assert sheet.footnote.text() == FOOTNOTE
    assert name.isVisible() and choose.isVisible()
    assert sheet.isAncestorOf(name)
    assert QApplication.focusWidget() is sheet.done
    scroll = sheet.findChild(QScrollArea)

    assert scroll is not None and scroll.focusPolicy() == Qt.FocusPolicy.NoFocus
    label, slot = sheet._rows["save"]

    assert label.width() == 110
    assert slot.x() - (label.x() + label.width()) == 12
    assert sheet._rows["keyfile"][1].y() - (slot.y() + slot.height()) == 14
    titles = [title for title in sheet.findChildren(QLabel) if title.text() == "Options"]

    assert [title.font().pixelSize() for title in titles] == [16]

    sheet.set_row_visible("keyfile", False)

    assert not choose.isVisible()
    assert not sheet.is_row_visible("keyfile")

    sheet.done.click()

    assert not sheet.isVisible()
    assert closed == [None]
    assert QApplication.focusWidget() is opener


def test_esc_closes_the_options_sheet_only_while_open(qtbot: QtBot, host: QWidget) -> None:
    opener = QPushButton(ALL_OPTIONS)
    _show(qtbot, host, opener)
    sheet, name, _choose = _rows(host)
    closed: list[object] = []
    sheet.closed.connect(closed.append)
    sheet.show_for("harbour.png → harbour-2.png", opener)
    name.setFocus()
    QTest.keyClick(name, Qt.Key.Key_Escape)  # from a row: the key reaches the sheet

    assert not sheet.isVisible()
    assert QApplication.focusWidget() is opener

    QTest.keyClick(sheet, Qt.Key.Key_Escape)

    assert closed == [None]


# — Research banner, stylesheet, icons —


def test_a_segments_tag_sits_after_its_label_and_greys_out_with_it(
    qtbot: QtBot, host: QWidget
) -> None:
    control = SegmentedControl(
        [("classical", "Classical", ""), ("hybrid", "Hybrid post-quantum", "atom")],
        tags={"hybrid": "Experimental"},
    )
    _show(qtbot, host, control)
    classical, hybrid = control.button("classical"), control.button("hybrid")
    tag = hybrid.findChild(QLabel)
    assert isinstance(tag, QLabel)

    assert classical.findChild(QLabel) is None
    assert classical.icon().isNull()
    assert tag.text() == "Experimental"
    assert tag.property("tag") == "experimental"
    assert hybrid.rect().contains(tag.geometry())
    assert tag.x() > hybrid.fontMetrics().horizontalAdvance(hybrid.text())  # after the label
    assert tag.testAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)

    QTest.mouseClick(hybrid, Qt.MouseButton.LeftButton, pos=tag.geometry().center())

    assert control.value() == "hybrid"  # a click on the tag chooses its segment

    control.set_value("classical")
    hybrid.setEnabled(False)

    assert not tag.isEnabled()
    assert control.value() == "classical"


def test_the_research_banner_says_what_research_means(qtbot: QtBot, host: QWidget) -> None:
    banner = ResearchBanner()
    _show(qtbot, host, banner)

    assert banner.objectName() == "researchBanner"
    assert banner.text.text() == RESEARCH_BANNER
    assert banner.text.font().pixelSize() == 12


def test_the_stylesheet_parses(qtbot: QtBot) -> None:
    messages: list[str] = []
    previous = qInstallMessageHandler(lambda _kind, _context, text: messages.append(text))

    try:
        app = QApplication.instance()
        assert isinstance(app, QApplication)
        app.setStyleSheet("")
        theme.apply(app)
        widget = StepHeader(1, "What to hide")
        qtbot.addWidget(widget)
        widget.show()
        app.processEvents()
    finally:
        qInstallMessageHandler(previous)

    assert not [text for text in messages if "style" in text.lower()]
    assert widget.title.font().pixelSize() == 14


@pytest.mark.parametrize("name", NEW_ICONS)
def test_the_new_icons_are_plain_phosphor_svgs(name: str) -> None:
    text = (theme.RESOURCES / "icons" / f"{name}.svg").read_text(encoding="utf-8")

    assert set(re.findall(r"<(\w+)", text)) == {"svg", "path"}
    assert 'viewBox="0 0 256 256" fill="currentColor"' in text
    assert "href" not in text and "script" not in text
    assert not theme.pixmap(name, theme.ACCENT, 16).isNull()
