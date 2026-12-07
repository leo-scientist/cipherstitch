"""The Reveal page's layout: the two steps, the error block of a reveal that finds nothing,
the Options line with its popovers and sheet in each mode, and the window around them."""

import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6")

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton, QVBoxLayout, QWidget
from pytestqt.qtbot import QtBot

from cipherstitch import payload, service
from cipherstitch.catalog import CipherId, MethodId
from cipherstitch.errors import NoHiddenDataError
from cipherstitch.gui import file_dialogs
from cipherstitch.gui.main_window import MainWindow
from cipherstitch.gui.pages import reveal_page
from cipherstitch.gui.pages.reveal_options import (
    FINDS_THE_METHOD,
    NEXT_REVEAL,
    NOTES,
    RevealChoices,
    reveal_tokens,
)
from cipherstitch.gui.pages.reveal_page import PLAIN_PLACEHOLDER, RevealPage
from cipherstitch.gui.pages.reveal_status import (
    CANT_TELL,
    CANT_TELL_PLAIN,
    ENCRYPTED_HINT,
    KEY_HINT,
    NOTHING_FOUND,
    NOTHING_FOUND_PLAIN,
    RESEARCH_HINT,
    STANDARD_HINT,
)
from cipherstitch.gui.widgets.error_block import ErrorBlock
from cipherstitch.params.settings import Settings

from .conftest import ImageFactory
from .gui_support import STRONG, isolated_session, new_window

NOT_FOUND = NoHiddenDataError(payload.NOT_FOUND_MESSAGE)


@pytest.fixture(autouse=True)
def session(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    isolated_session(monkeypatch, tmp_path)


@pytest.fixture
def window(qtbot: QtBot, tmp_path: Path) -> MainWindow:
    window = new_window(qtbot, tmp_path)
    window.mode.set_value("reveal")

    return window


def _shown(qtbot: QtBot, window: MainWindow) -> None:
    """Shown and active: the focus tests need it (waitActive returns at once offscreen)."""
    window.show()
    window.activateWindow()
    qtbot.waitUntil(window.isActiveWindow)


def _token_ids(page: RevealPage) -> list[str]:
    return [token.id for token in page.option_control.line.tokens()]


def _hidden_file(window: MainWindow, qtbot: QtBot, cover: Path, secret: Path) -> Path:
    """``secret`` hidden in ``cover`` by the Hide page, in Standard mode."""
    hide = window.hide_page
    hide.set_payload_file(secret)
    hide.set_carrier_file(cover)
    hide.password.line_edit.setText(STRONG)
    hide.password.repeat_edit.setText(STRONG)
    hide.footer.primary.click()
    qtbot.waitUntil(lambda: hide.footer.status_text.text().startswith("Saved as"))
    path = hide._last_output
    assert path is not None

    return path


def test_the_steps_and_the_status_follow_the_file_and_the_reveal(
    window: MainWindow, qtbot: QtBot, make_image: ImageFactory, secret_file: Path, tmp_path: Path
) -> None:
    reveal = window.reveal_page
    steps = (reveal.file_step, reveal.password_step)

    assert reveal.carrier_drop.isVisibleTo(reveal)
    assert not reveal.carrier_chip.isVisibleTo(reveal)
    assert [step.is_done() for step in steps] == [False, False]
    assert reveal.footer.status_text.text() == "Choose the file to reveal"
    assert reveal.footer.primary.text() == "Reveal"
    assert not reveal.footer.primary.isEnabled()

    hidden = _hidden_file(window, qtbot, make_image(size=(320, 240)), secret_file)
    reveal.set_carrier_file(hidden)

    assert reveal.carrier_chip.isVisibleTo(reveal)
    assert not reveal.carrier_drop.isVisibleTo(reveal)
    assert reveal.carrier_chip.title.text() == hidden.name
    assert [step.is_done() for step in steps] == [True, False]
    assert reveal.footer.status_text.text() == "Ready"
    assert reveal.footer.primary.isEnabled()

    reveal.password.setText(STRONG)

    assert reveal.password_step.is_done()

    reveal.footer.primary.click()
    qtbot.waitUntil(lambda: reveal.result_card.isVisibleTo(reveal))

    assert reveal.footer.status_text.text() == "Revealed"
    assert (tmp_path / "out" / secret_file.name).read_bytes() == secret_file.read_bytes()

    window.research_switch.click()  # the file is checked again and the card stays

    assert reveal.result_card.isVisibleTo(reveal)
    assert reveal.footer.status_text.text() == "Revealed"

    reveal.set_carrier_file(hidden)  # a new reveal to come

    assert not reveal.result_card.isVisibleTo(reveal)
    assert reveal.footer.status_text.text() == "Ready"


def test_nothing_found_shows_one_error_block_with_the_hints(
    window: MainWindow, qtbot: QtBot, make_image: ImageFactory
) -> None:
    reveal = window.reveal_page
    reveal.set_carrier_file(make_image())
    reveal.footer.primary.click()
    qtbot.waitUntil(lambda: reveal.error.isVisibleTo(reveal))

    assert reveal.error.title.text() == NOTHING_FOUND
    assert reveal.error.hints() == (CANT_TELL, ENCRYPTED_HINT, KEY_HINT, STANDARD_HINT)
    assert reveal.password.property("error") is True
    assert reveal.footer.status_text.text() == "Ready"  # the block says it all

    reveal.password.setText("x")  # any edit clears it

    assert reveal.error.isHidden()
    assert not reveal.password.property("error")

    reveal._inputs = ("x", None)
    reveal._on_failed(NOT_FOUND)

    assert reveal.error.hints() == (CANT_TELL, STANDARD_HINT)  # a password was typed

    reveal._on_failed(NoHiddenDataError("Hidden data is truncated"))  # found, but damaged

    assert reveal.error.title.text() == "Hidden data is truncated."
    assert reveal.error.hints() == ()
    assert not reveal.password.property("error")


def test_a_research_reveal_names_what_to_check(
    window: MainWindow, make_image: ImageFactory
) -> None:
    reveal = window.reveal_page
    window.research_switch.click()
    reveal.set_carrier_file(make_image())
    reveal._inputs = (None, reveal.research_reveal())
    reveal._on_failed(NOT_FOUND)

    assert reveal.error.title.text() == NOTHING_FOUND
    assert reveal.error.hints() == (CANT_TELL, ENCRYPTED_HINT, KEY_HINT, RESEARCH_HINT)

    reveal.cipher.setCurrentIndex(reveal._ciphers.index(CipherId.NONE))
    reveal.cipher.activated.emit(reveal.cipher.currentIndex())
    reveal._inputs = (None, reveal.research_reveal())
    reveal._on_failed(NOT_FOUND)

    assert reveal.error.title.text() == NOTHING_FOUND_PLAIN  # no password was tried
    assert reveal.error.hints() == (CANT_TELL_PLAIN, RESEARCH_HINT)
    assert not reveal.password.property("error")


def test_other_failures_go_to_the_footer_until_the_next_reveal(
    window: MainWindow, make_image: ImageFactory
) -> None:
    reveal = window.reveal_page
    reveal.set_carrier_file(make_image())
    reveal._on_failed(OSError("Disk full"))

    assert reveal.error.isHidden()
    assert reveal.footer.status_text.text() == "Disk full"

    reveal.password.setText("typed")  # the footer keeps it

    assert reveal.footer.status_text.text() == "Disk full"

    reveal.set_carrier_file(make_image("other.png"))

    assert reveal.footer.status_text.text() == "Ready"


def test_the_tokens_follow_the_mode_and_the_encryption(window: MainWindow, tmp_path: Path) -> None:
    reveal = window.reveal_page
    control = reveal.option_control

    def labels() -> dict[str, str]:
        return {token.id: token.label for token in control.line.tokens()}

    assert labels() == {
        "auto": FINDS_THE_METHOD,
        "keyfile": "No keyfile",
        "save": str(tmp_path / "out"),
    }
    assert control.sheet.is_row_visible("keyfile")
    assert not control.sheet.is_row_visible("method")

    window.research_switch.click()

    assert _token_ids(reveal) == ["method", "cipher", "params", "keyfile", "save"]
    assert labels()["cipher"] == "AES-256-GCM"
    assert labels()["params"] == "Standard parameters"

    reveal.set_settings(Settings.of({"stc.h": 4}))
    reveal.cipher.setCurrentIndex(reveal._ciphers.index(CipherId.NONE))
    reveal.cipher.activated.emit(reveal.cipher.currentIndex())

    assert labels() == {
        "method": "LSB",
        "cipher": "No encryption",
        "params": "1 changed",
        "save": str(tmp_path / "out"),
    }
    assert not control.sheet.is_row_visible("keyfile")
    assert not reveal.password.isEnabled()
    assert reveal.password.placeholderText() == PLAIN_PLACEHOLDER

    window.research_switch.click()  # Standard keeps Research's choices for its return

    assert _token_ids(reveal) == ["auto", "keyfile", "save"]
    assert reveal.password.isEnabled()

    window.research_switch.click()

    assert labels()["cipher"] == "No encryption"


def test_standards_method_token_opens_its_note_alone(qtbot: QtBot, window: MainWindow) -> None:
    control = window.reveal_page.option_control
    _shown(qtbot, window)
    token = control.line.button("auto")
    token.click()

    assert control.popover.isVisible()
    assert control.popover.row() is None
    assert control.popover.title.text() == "Method"
    assert control.popover.note.text() == NOTES["auto"]

    QTest.keyClick(control.popover.all_options, Qt.Key.Key_Escape)

    assert not control.popover.isVisible()
    assert window.focusWidget() is token  # no active window after a popup, offscreen


def test_a_reveal_popover_moves_its_row_and_gives_it_back(
    qtbot: QtBot, window: MainWindow, make_image: ImageFactory
) -> None:
    reveal = window.reveal_page
    control = reveal.option_control
    window.research_switch.click()
    reveal.set_carrier_file(make_image())
    _shown(qtbot, window)
    home = reveal.method.parentWidget()
    token = control.line.button("method")
    token.click()

    assert control.popover.row() is reveal.method
    assert control.popover.note.text() == (
        "Files carry no settings, so this must be the method used for hiding."
    )

    index = reveal._methods.index(MethodId.LSB_REPLACEMENT)
    reveal.method.setCurrentIndex(index)  # as a pick in the open list does
    reveal.method.activated.emit(index)

    assert token.text() == "Sequential LSB replacement"  # at once
    assert reveal.research_reveal().method == MethodId.LSB_REPLACEMENT

    QTest.keyClick(reveal.method, Qt.Key.Key_Escape)

    assert not control.popover.isVisible()
    assert reveal.method.parentWidget() is home
    assert window.focusWidget() is token


def test_the_research_sheet_holds_every_row_and_the_note(qtbot: QtBot, window: MainWindow) -> None:
    reveal = window.reveal_page
    control = reveal.option_control
    window.research_switch.click()
    _shown(qtbot, window)
    rows = (reveal.method, reveal.cipher, reveal.parameters, reveal.keyfile, reveal.output_dir)
    control.line.all_options.click()

    assert control.sheet.isVisible()
    assert control.sheet.geometry() == window._root.rect()
    assert control.sheet.subtitle.text() == NEXT_REVEAL
    assert all(row.isVisible() for row in rows)
    assert reveal.no_settings_note.isVisible()
    assert not window.pages.isEnabled()
    assert not window.research_switch.isEnabled()
    assert window._is_busy()  # dropped files wait

    QTest.keyClick(control.sheet.done, Qt.Key.Key_Escape)

    assert not control.sheet.isVisible()
    assert window.pages.isEnabled()
    assert QApplication.focusWidget() is control.line.all_options


@pytest.mark.parametrize("change", ["research", "page", "work"])
def test_reveal_popovers_and_the_sheet_close_when_the_form_changes(
    qtbot: QtBot,
    window: MainWindow,
    make_image: ImageFactory,
    monkeypatch: pytest.MonkeyPatch,
    change: str,
) -> None:
    reveal = window.reveal_page
    control = reveal.option_control
    reveal.set_carrier_file(make_image())
    _shown(qtbot, window)
    control.line.button("save").click()

    assert control.popover.isVisible()

    if change == "research":
        window.research_switch.click()
    elif change == "page":
        window.mode.set_value("hide")
    else:
        resume = threading.Event()
        monkeypatch.setattr(service, "reveal", lambda *_args: resume.wait(timeout=5))
        reveal.footer.primary.click()
        resume.set()

    assert not control.popover.isVisible()
    assert control.sheet.isAncestorOf(reveal.output_dir)
    qtbot.waitUntil(lambda: not reveal.has_tasks())

    window.mode.set_value("reveal")
    control.line.all_options.click()
    window.mode.set_value("hide")  # as a profile opened from Finder does, the other way

    assert not control.sheet.isVisible()
    assert window.pages.isEnabled()


def test_the_editor_from_the_parameters_popover_returns_to_its_token(
    qtbot: QtBot, window: MainWindow
) -> None:
    reveal, editor = window.reveal_page, window.parameter_editor
    control = reveal.option_control
    window.research_switch.click()
    _shown(qtbot, window)
    token = control.line.button("params")
    token.click()
    reveal.parameters.edit.click()

    assert not control.popover.isVisible()
    assert editor.isVisible()
    assert editor.subtitle.text() == "LSB · AES-256-GCM · all Standard"

    editor.presets.activated.emit(editor.presets.findText("Fast STC (h = 4)"))
    editor.done.click()

    assert window.pages.isEnabled()
    assert window.focusWidget() is token
    assert token.text() == "2 changed"
    assert window.hide_page.options().settings == Settings()  # each page keeps its own


def _dialog_chooses(monkeypatch: pytest.MonkeyPatch, path: Path) -> None:
    """Every open dialog picks ``path``: through ``file_dialogs``, which closes popovers."""
    dialog = SimpleNamespace(getOpenFileName=lambda *_args: (str(path), ""))
    monkeypatch.setattr(file_dialogs, "QFileDialog", dialog)


def test_a_keyfile_refused_in_the_reveal_popover_shows_why_there(
    qtbot: QtBot, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reveal = window.reveal_page
    control = reveal.option_control
    short = tmp_path / "small.bin"
    short.write_bytes(b"k")
    _dialog_chooses(monkeypatch, short)
    _shown(qtbot, window)
    control.line.button("keyfile").click()
    reveal.keyfile.chip.change_requested.emit()  # a click on the chip in the popover
    qtbot.waitUntil(control.popover.isVisible)

    assert control.popover.row() is reveal.keyfile
    assert reveal.keyfile.problem.text().startswith("Keyfile small.bin is too short")


def test_a_profile_refused_in_the_reveal_popover_shows_why_there(
    qtbot: QtBot, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reveal = window.reveal_page
    control = reveal.option_control
    broken = tmp_path / "bad.csprofile"
    broken.write_text("{", encoding="utf-8")
    _dialog_chooses(monkeypatch, broken)
    window.research_switch.click()
    _shown(qtbot, window)
    control.line.button("params").click()
    reveal.parameters.load.click()
    qtbot.waitUntil(control.popover.isVisible)

    assert control.popover.row() is reveal.parameters
    assert reveal.parameters.notice.messages() == ("bad.csprofile is not a CipherStitch profile.",)


def test_a_profile_opened_with_the_app_that_cant_be_used_opens_the_sheet(
    window: MainWindow, tmp_path: Path
) -> None:
    """The Parameters row, which says why, lives in the Options sheet."""
    broken = tmp_path / "bad.csprofile"
    broken.write_text("{", encoding="utf-8")
    reveal = window.reveal_page
    control = reveal.option_control
    window.mode.set_value("hide")
    window.show()
    window.open_profile(broken)

    assert window.mode.value() == "reveal"
    assert control.sheet.isVisible()
    assert reveal.parameters.isVisible()
    assert reveal.parameters.notice.messages() == ("bad.csprofile is not a CipherStitch profile.",)
    assert not window.pages.isEnabled()

    control.sheet.done.click()
    good = tmp_path / "fast.csprofile"
    good.write_text(
        '{"format": "cipherstitch-profile", "version": 1, "defaults": 1, "params": {"stc.h": 4}}',
        encoding="utf-8",
    )
    window.open_profile(good)

    assert not control.sheet.isVisible()
    assert control.line.button("params").text() == "1 changed"


def test_the_drop_card_and_the_folder_button_choose_through_dialogs(
    window: MainWindow, make_image: ImageFactory, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reveal = window.reveal_page
    received = make_image("harbour-2.png")
    folder = tmp_path / "chosen"
    folder.mkdir()
    monkeypatch.setattr(reveal_page, "open_file_name", lambda *_args: str(received))
    monkeypatch.setattr(reveal_page, "existing_folder", lambda *_args: str(folder))
    reveal.carrier_drop.click()
    save_row = reveal.output_dir.parentWidget()
    assert save_row is not None
    browse = save_row.findChildren(QPushButton)[0]
    browse.click()

    assert reveal.carrier_path == received
    assert reveal.output_dir.text() == str(folder)
    assert reveal.option_control.line.button("save").accessibleName() == f"Save to: {folder}"

    monkeypatch.setattr(reveal_page, "open_file_name", lambda *_args: "")
    monkeypatch.setattr(reveal_page, "existing_folder", lambda *_args: "")
    reveal.carrier_chip.change_requested.emit()  # cancelled: nothing changes
    browse.click()

    assert reveal.carrier_path == received
    assert reveal.output_dir.text() == str(folder)


def test_a_refused_profile_opened_during_a_reveal_waits_for_it(
    qtbot: QtBot,
    window: MainWindow,
    make_image: ImageFactory,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The sheet would cover Cancel and sit over the disabled form: it opens once idle."""
    broken = tmp_path / "bad.csprofile"
    broken.write_text("{", encoding="utf-8")
    reveal = window.reveal_page
    control = reveal.option_control
    resume = threading.Event()
    monkeypatch.setattr(service, "reveal", lambda *_args: resume.wait(timeout=5))
    window.research_switch.click()
    reveal.set_carrier_file(make_image())
    window.show()
    reveal.footer.primary.click()
    window.open_profile(broken)

    assert reveal.footer.is_working
    assert not control.sheet.isVisible()

    resume.set()
    qtbot.waitUntil(lambda: not reveal.footer.is_working)

    assert control.sheet.isVisible()
    assert reveal.parameters.notice.messages() == ("bad.csprofile is not a CipherStitch profile.",)

    control.sheet.done.click()
    reveal.footer.primary.click()  # the next reveal opens nothing
    qtbot.waitUntil(lambda: not reveal.footer.is_working)

    assert not control.sheet.isVisible()


def test_the_error_block_asks_for_the_height_of_its_lines(qtbot: QtBot) -> None:
    host = QWidget()
    qtbot.addWidget(host)
    host.setFixedWidth(240)
    block = ErrorBlock()
    QVBoxLayout(host).addWidget(block)

    assert block.isHidden()

    host.show()
    block.show_error("Nothing found.", ["A long line that wraps " * 4, "Another"])
    qtbot.waitUntil(lambda: block.width() > 0)
    one_line = block.fontMetrics().lineSpacing()

    assert block.hints() == ("A long line that wraps " * 4, "Another")
    assert block.minimumHeight() > 4 * one_line

    block.clear()

    assert block.isHidden()
    assert block.hints() == ()
    assert block.title.text() == ""


def _labels(choices: RevealChoices) -> list[tuple[str, str]]:
    return [(token.id, token.label) for token in reveal_tokens(choices)]


def test_standard_finds_the_method_and_research_names_it(tmp_path: Path) -> None:
    standard = RevealChoices(
        is_research=False, is_encrypted=True, has_keyfile=False, output_dir=tmp_path
    )
    research = RevealChoices(
        is_research=True,
        is_encrypted=True,
        has_keyfile=True,
        output_dir=tmp_path,
        method="LSB",
        cipher="AES-256-GCM",
        changed=2,
    )
    plain = RevealChoices(
        is_research=True,
        is_encrypted=False,
        has_keyfile=False,
        output_dir=tmp_path,
        method="LSB",
        cipher="No encryption",
    )
    folder = str(tmp_path)

    assert _labels(standard) == [
        ("auto", FINDS_THE_METHOD),
        ("keyfile", "No keyfile"),
        ("save", folder),
    ]
    assert _labels(research) == [
        ("method", "LSB"),
        ("cipher", "AES-256-GCM"),
        ("params", "2 changed"),
        ("keyfile", "Keyfile"),
        ("save", folder),
    ]
    assert _labels(plain) == [  # no keyfile without a password
        ("method", "LSB"),
        ("cipher", "No encryption"),
        ("params", "Standard parameters"),
        ("save", folder),
    ]
    assert not any(token.is_warning for token in reveal_tokens(plain))
