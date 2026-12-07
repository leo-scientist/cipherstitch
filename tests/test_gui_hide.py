"""The Hide page's layout: the steps, the carrier kind that follows the file, the Options line
with a popover per token and the sheet with every option, and the window around them."""

import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6")

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QWidget
from pytestqt.qtbot import QtBot

from cipherstitch import service
from cipherstitch.catalog import CarrierKind, CipherId, MethodId
from cipherstitch.gui import file_dialogs
from cipherstitch.gui.main_window import WINDOW_MIN_HEIGHT, MainWindow
from cipherstitch.gui.pages.hide_options import NEXT_HIDE, NO_OUTPUT
from cipherstitch.gui.widgets import keyfile as keyfile_widget
from cipherstitch.params.settings import Settings

from .conftest import ImageFactory
from .gui_support import STRONG, isolated_session, new_window, screen_height, wav

ROWS = ("method", "cipher", "keyfile", "params", "save")


@pytest.fixture(autouse=True)
def session(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    isolated_session(monkeypatch, tmp_path)


@pytest.fixture
def window(qtbot: QtBot, tmp_path: Path) -> MainWindow:
    return new_window(qtbot, tmp_path)


def _shown(qtbot: QtBot, window: MainWindow) -> None:
    """Shown and active: the focus tests need it (waitActive returns at once offscreen)."""
    window.show()
    window.activateWindow()
    qtbot.waitUntil(window.isActiveWindow)


def _ready(window: MainWindow, make_image: ImageFactory, secret: Path) -> None:
    hide = window.hide_page
    hide.set_payload_file(secret)
    hide.set_carrier_file(make_image(size=(320, 240)))
    hide.password.line_edit.setText(STRONG)
    hide.password.repeat_edit.setText(STRONG)


def test_the_carrier_kind_follows_the_file(
    window: MainWindow, make_image: ImageFactory, tmp_path: Path
) -> None:
    """No carrier control: the chosen file decides the kind, the methods and the chip."""
    hide = window.hide_page

    assert hide.options().carrier == CarrierKind.IMAGE  # images until a file is chosen
    assert hide.option_control.line.button("method").text() == "LSB"
    assert hide.carrier_drop.isVisibleTo(hide)
    assert not hide.carrier_card.isVisibleTo(hide)

    hide.set_carrier_file(make_image("harbour.png"))

    assert hide.options().carrier == CarrierKind.IMAGE
    assert hide.carrier_chip.meta.text() == "Photo · 96 × 72 · PNG"
    assert hide.carrier_card.isVisibleTo(hide)
    assert not hide.carrier_drop.isVisibleTo(hide)

    hide.set_carrier_file(wav(tmp_path / "voice.wav"))

    assert hide.options().carrier == CarrierKind.AUDIO
    assert hide.options().method == MethodId.AUDIO_LSB
    assert hide.carrier_chip.meta.text().startswith("Recording · ")
    assert hide.carrier_icon() == "waveform"
    assert hide.option_control.line.button("method").text() == "Audio LSB"

    text = tmp_path / "notes.txt"
    text.write_text("Lanterns over the harbour. " * 40, encoding="utf-8")

    assert not hide.set_carrier_file(text)  # Standard takes photos and audio
    assert hide.options().carrier == CarrierKind.AUDIO

    broken = tmp_path / "broken.wav"
    broken.write_bytes(b"not a recording")
    hide.set_carrier_file(broken)

    assert hide.carrier_path is None
    assert hide.footer.status_text.text().startswith("Can't read broken.wav: ")
    assert (hide.options().carrier, hide.options().method) == (CarrierKind.IMAGE, MethodId.LSB)

    window.research_switch.click()

    assert hide.set_carrier_file(text)
    assert hide.options().carrier == CarrierKind.TEXT
    assert hide.options().method == MethodId.ZERO_WIDTH


def test_the_steps_turn_into_checks_as_they_are_answered(
    window: MainWindow, make_image: ImageFactory, secret_file: Path
) -> None:
    hide = window.hide_page
    steps = (hide.payload_step, hide.carrier_step, hide.secret_step)

    assert [step.is_done() for step in steps] == [False, False, False]
    assert hide.footer.status_text.text() == "Choose what to hide"
    assert not hide.footer.primary.isEnabled()

    hide.set_payload_file(secret_file)

    assert [step.is_done() for step in steps] == [True, False, False]
    assert hide.footer.status_text.text() == "Choose a file to hide it in"

    hide.set_carrier_file(make_image(size=(320, 240)))

    assert [step.is_done() for step in steps] == [True, True, False]
    assert hide.footer.status_text.text() == "Enter the password twice"

    hide.password.line_edit.setText(STRONG)
    hide.password.repeat_edit.setText(STRONG)

    assert [step.is_done() for step in steps] == [True, True, True]
    assert hide.footer.status_text.text() == "Ready"
    assert hide.footer.primary.text() == "Hide"
    assert hide.footer.primary.isEnabled()

    window.research_switch.click()
    hide.cipher.set_cipher(CipherId.NONE)

    # Ready, but no check: anyone who finds the payload can open it.
    assert not hide.secret_step.is_done()
    assert hide.no_encryption_warning.isVisibleTo(hide)
    assert not hide.password.isVisibleTo(hide)
    assert hide.footer.primary.isEnabled()


def test_a_message_can_be_typed_instead_of_a_file(window: MainWindow, secret_file: Path) -> None:
    hide = window.hide_page
    link = hide.payload_step.link
    hide.set_payload_file(secret_file)

    assert link.text() == "Type a message instead"
    assert hide.payload_chip.title.text() == secret_file.name

    link.click()

    assert link.text() == "Choose a file instead"
    assert hide.text.isVisibleTo(hide)
    assert not hide.payload_chip.isVisibleTo(hide)
    assert not hide.payload_step.is_done()

    hide.text.setPlainText("Meet at nine.")

    assert hide.payload_step.is_done()

    link.click()

    assert not hide.text.isVisibleTo(hide)
    assert hide.payload_chip.isVisibleTo(hide)  # the file is still chosen

    hide.payload_chip.remove_requested.emit()

    assert hide.payload_path is None
    assert hide.payload_card.isVisibleTo(hide)


def test_the_tokens_show_each_options_value(
    window: MainWindow, make_image: ImageFactory, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hide = window.hide_page
    control = hide.option_control
    hide._destination.custom = None
    hide._set_carrier(None)  # no carrier: no output yet

    def labels() -> dict[str, str]:
        return {token.id: token.label for token in control.line.tokens()}

    assert labels() == {
        "method": "LSB",
        "cipher": "AES-256-GCM",
        "keyfile": "No keyfile",
        "save": NO_OUTPUT,
    }
    assert control._notes["save"] == "CipherStitch never replaces an existing file."
    assert hide._options_subtitle() == NEXT_HIDE

    cover = make_image("harbour.png")
    hide.set_carrier_file(cover)
    output = hide._destination.path
    assert output is not None

    assert labels()["save"] == output.name
    assert control._notes["save"].startswith("Saved in ")
    assert hide._options_subtitle() == f"harbour.png → {output.name}"
    assert control._notes["method"].startswith("The Recommended method for this kind of file.")

    key = tmp_path / "key.bin"
    service.new_keyfile(key)
    monkeypatch.setattr(keyfile_widget, "open_file_name", lambda *_args: str(key))
    hide.keyfile.chip.change_requested.emit()

    assert labels()["keyfile"] == "Keyfile"

    window.research_switch.click()
    hide.cipher.set_cipher(CipherId.NONE)

    assert labels() == {
        "method": "LSB",
        "cipher": "No encryption",
        "params": "Standard parameters",
        "save": output.name,
    }
    assert control.line.button("cipher").property("warn") is True
    assert control._notes["method"] == "Every method for this file. Reveal must use the same one."

    hide.set_settings(Settings.of({"stc.h": 4}))

    assert labels()["params"] == "1 changed"
    assert control.line.button("params").property("warn") is True  # a Format parameter


def test_a_popover_moves_its_row_and_gives_it_back(
    qtbot: QtBot, window: MainWindow, make_image: ImageFactory, secret_file: Path
) -> None:
    hide = window.hide_page
    control = hide.option_control
    _ready(window, make_image, secret_file)
    _shown(qtbot, window)
    home = hide.cipher.parentWidget()
    token = control.line.button("cipher")
    token.click()

    assert control.popover.isVisible()
    assert control.popover.row() is hide.cipher
    assert control.popover.isAncestorOf(hide.cipher)
    assert control.popover.title.text() == "Encryption"
    assert control.popover.note.text() == (
        "The Recommended ciphers are equally safe. Reveal finds the cipher by itself."
    )

    hide.cipher.set_cipher(CipherId.CHACHA20)  # as the picker in the popover does

    assert token.text() == "ChaCha20-Poly1305"  # at once
    assert control.popover.isVisible()

    QTest.keyClick(hide.cipher, Qt.Key.Key_Escape)

    assert not control.popover.isVisible()
    assert hide.cipher.parentWidget() is home
    assert control.sheet.isAncestorOf(hide.cipher)
    assert window.focusWidget() is token  # no active window after a popup, offscreen


def test_the_sheet_holds_every_row_and_esc_gives_the_focus_back(
    qtbot: QtBot, window: MainWindow
) -> None:
    hide = window.hide_page
    control = hide.option_control
    window.research_switch.click()
    _shown(qtbot, window)
    rows = (hide.method, hide.cipher, hide.keyfile, hide.parameters, hide.output)

    assert all(control.sheet.isAncestorOf(row) for row in rows)
    assert all(control.sheet.is_row_visible(option_id) for option_id in ROWS)

    control.line.all_options.click()

    assert control.sheet.isVisible()
    assert control.sheet.geometry() == window._root.rect()
    assert control.sheet.subtitle.text() == hide._options_subtitle()
    assert all(row.isVisible() for row in rows)
    assert not any(widget.isEnabled() for widget in (window.mode, window.research_switch))
    assert not window.pages.isEnabled()

    QTest.keyClick(control.sheet.done, Qt.Key.Key_Escape)

    assert not control.sheet.isVisible()
    assert window.pages.isEnabled()
    assert QApplication.focusWidget() is control.line.all_options


def test_all_options_from_a_popover_opens_the_sheet(qtbot: QtBot, window: MainWindow) -> None:
    hide = window.hide_page
    control = hide.option_control
    _shown(qtbot, window)
    token = control.line.button("method")
    token.click()
    control.popover.all_options.click()

    assert not control.popover.isVisible()
    assert control.sheet.isVisible()
    assert control.sheet.isAncestorOf(hide.method)  # back home, in the sheet

    control.sheet.done.click()

    assert window.focusWidget() is token


@pytest.mark.parametrize("change", ["research", "page", "work"])
def test_popovers_and_the_sheet_close_when_the_form_changes(
    qtbot: QtBot,
    window: MainWindow,
    make_image: ImageFactory,
    secret_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    change: str,
) -> None:
    hide = window.hide_page
    control = hide.option_control
    _ready(window, make_image, secret_file)
    _shown(qtbot, window)
    control.line.button("save").click()

    assert control.popover.isVisible()

    if change == "research":
        window.research_switch.click()
    elif change == "page":
        window.mode.set_value("reveal")
    else:
        resume = threading.Event()
        monkeypatch.setattr(service, "hide", lambda *_args: resume.wait(timeout=5))
        hide.footer.primary.click()
        resume.set()

    assert not control.popover.isVisible()
    assert control.sheet.isAncestorOf(hide.output)
    qtbot.waitUntil(lambda: not hide.has_tasks())

    window.mode.set_value("hide")
    control.line.all_options.click()
    window.mode.set_value("reveal")  # as a profile opened from Finder does

    assert not control.sheet.isVisible()
    assert window.pages.isEnabled()


def test_the_editor_opens_over_the_sheet_and_closes_back_to_it(
    qtbot: QtBot, window: MainWindow
) -> None:
    hide, editor = window.hide_page, window.parameter_editor
    control = hide.option_control
    window.research_switch.click()
    _shown(qtbot, window)
    control.line.all_options.click()
    hide.parameters.edit.click()

    assert editor.isVisible()
    assert not control.sheet.isEnabled()  # out of the Tab chain under the editor

    editor.done.click()

    assert control.sheet.isVisible()
    assert control.sheet.isEnabled()
    assert not window.pages.isEnabled()  # the sheet still covers the window
    assert QApplication.focusWidget() is hide.parameters.edit

    control.sheet.done.click()
    token = control.line.button("params")
    token.click()

    assert control.popover.row() is hide.parameters

    hide.parameters.edit.click()

    assert not control.popover.isVisible()
    assert control.sheet.isAncestorOf(hide.parameters)
    assert editor.isVisible()

    editor.presets.activated.emit(editor.presets.findText("Fast STC (h = 4)"))
    editor.done.click()

    assert window.pages.isEnabled()
    assert window.focusWidget() is token
    assert token.text() == "2 changed"


def test_a_profile_opened_while_the_sheet_is_open_goes_to_reveal(
    window: MainWindow, tmp_path: Path
) -> None:
    profile = tmp_path / "fast.csprofile"
    profile.write_text(
        '{"format": "cipherstitch-profile", "version": 1, "defaults": 1, "params": {"stc.h": 4}}',
        encoding="utf-8",
    )
    window.show()
    window.hide_page.option_control.line.all_options.click()
    window.open_profile(profile)

    assert not window.hide_page.option_control.sheet.isVisible()
    assert window.mode.value() == "reveal"
    assert window.reveal_page.research_reveal().settings == Settings.of({"stc.h": 4})


def test_a_file_dialog_closes_the_popover_first(
    qtbot: QtBot, window: MainWindow, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A native dialog would open under the popover that holds the row asking for it."""
    hide = window.hide_page
    control = hide.option_control
    _shown(qtbot, window)
    control.line.button("keyfile").click()
    popover_shown: list[bool] = []

    def open_file(*_args: object) -> tuple[str, str]:
        popover_shown.append(control.popover.isVisible())

        return "", ""

    monkeypatch.setattr(file_dialogs, "QFileDialog", SimpleNamespace(getOpenFileName=open_file))
    hide.keyfile.chip.change_requested.emit()

    assert popover_shown == [False]
    assert control.sheet.isAncestorOf(hide.keyfile)


def test_dropped_files_wait_while_the_sheet_is_open(window: MainWindow) -> None:
    window.show()
    window.hide_page.option_control.line.all_options.click()

    assert window._is_busy()

    window.hide_page.option_control.sheet.done.click()

    assert not window._is_busy()


def test_the_ready_form_shows_whole_on_a_small_laptop(
    qtbot: QtBot,
    window: MainWindow,
    make_image: ImageFactory,
    secret_file: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The window's minimum fits a 1366 × 768 screen, and at 800 × 700 the ready Standard
    form needs no scrolling."""
    screen_height(monkeypatch, 768)
    window.show()
    hide = window.hide_page

    assert window.minimumHeight() == WINDOW_MIN_HEIGHT <= 768 - 48

    _ready(window, make_image, secret_file)
    window.resize(window.width(), 700)
    qtbot.waitUntil(lambda: window.height() == 700 and hide.carrier_card.height() > 0)
    bar = hide.scroll_area.verticalScrollBar()

    assert hide.footer.primary.isEnabled()
    assert bar.maximum() == 0
    assert hide.body.sizeHint().height() <= hide.scroll_area.viewport().height()


def test_the_payload_chip_and_the_tokens_name_the_files(
    window: MainWindow, make_image: ImageFactory, tmp_path: Path
) -> None:
    hide = window.hide_page
    secret = tmp_path / "contract-draft.pdf"
    secret.write_bytes(bytes(2500))
    hide.set_payload_file(secret)

    assert (hide.payload_chip.title.text(), hide.payload_chip.meta.text()) == (
        "contract-draft.pdf",
        "2.4 KiB",
    )
    assert hide.option_control.line.button("save").text() == "embedded.png"

    removes = [w for w in hide.payload_chip.findChildren(QWidget) if w.objectName() == "chipRemove"]

    assert len(removes) == 1


def test_the_keyfile_chip_works_by_keyboard_and_mouse(
    window: MainWindow, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The keyfile row's compact chip is a button: Space, Return and a left click choose."""
    chip = window.hide_page.keyfile.chip
    asked: list[str] = []

    def open_file(_parent: QWidget, title: str, *_rest: str) -> tuple[str, str]:
        asked.append(title)

        return "", ""

    monkeypatch.setattr(file_dialogs, "QFileDialog", SimpleNamespace(getOpenFileName=open_file))

    for key in (Qt.Key.Key_Space, Qt.Key.Key_Return, Qt.Key.Key_A):
        QTest.keyClick(chip, key)

    for button in (Qt.MouseButton.LeftButton, Qt.MouseButton.RightButton):
        QTest.mouseClick(chip, button)

    assert asked == ["Choose keyfile"] * 3


def test_the_open_popover_and_sheet_follow_the_options(
    qtbot: QtBot, window: MainWindow, make_image: ImageFactory
) -> None:
    """A popover whose option goes away closes; an open sheet's subtitle follows the output."""
    hide = window.hide_page
    control = hide.option_control
    window.research_switch.click()
    _shown(qtbot, window)
    control.line.button("keyfile").click()

    assert control.popover.isVisible()

    hide.cipher.set_cipher(CipherId.NONE)  # no keyfile without encryption

    assert not control.popover.isVisible()
    assert control.sheet.isAncestorOf(hide.keyfile)

    hide.set_carrier_file(make_image("scan.tif"))
    control.line.all_options.click()
    hide.output_format.activated.emit(hide.output_format.findText("BMP"))

    assert control.sheet.subtitle.text() == "scan.tif → embedded.bmp"


def _dialog_chooses(monkeypatch: pytest.MonkeyPatch, path: Path) -> None:
    """Every open dialog picks ``path``: through ``file_dialogs``, which closes popovers."""
    dialog = SimpleNamespace(getOpenFileName=lambda *_args: (str(path), ""))
    monkeypatch.setattr(file_dialogs, "QFileDialog", dialog)


def test_a_keyfile_refused_in_its_popover_shows_why_there(
    qtbot: QtBot, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The dialog closed the popover and the row went home to the closed sheet: the popover
    opens again, so the reason shows where the file was chosen."""
    hide = window.hide_page
    control = hide.option_control
    short = tmp_path / "small.bin"
    short.write_bytes(b"k")
    _dialog_chooses(monkeypatch, short)
    _shown(qtbot, window)
    token = control.line.button("keyfile")
    token.click()
    hide.keyfile.chip.change_requested.emit()  # a click on the chip in the popover
    qtbot.waitUntil(control.popover.isVisible)

    assert control.popover.row() is hide.keyfile
    assert hide.keyfile.problem.isVisible()
    assert hide.keyfile.problem.text().startswith("Keyfile small.bin is too short")
    assert token.text() == "No keyfile"

    control.popover.close()
    control.line.all_options.click()
    hide.keyfile.chip.change_requested.emit()  # from the sheet, which shows it already
    qtbot.wait(20)

    assert not control.popover.isVisible()
    assert control.sheet.isVisible()


def test_a_profile_refused_in_its_popover_shows_why_there(
    qtbot: QtBot, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hide = window.hide_page
    control = hide.option_control
    broken = tmp_path / "bad.csprofile"
    broken.write_text("{", encoding="utf-8")
    _dialog_chooses(monkeypatch, broken)
    window.research_switch.click()
    _shown(qtbot, window)
    control.line.button("params").click()
    hide.parameters.load.click()
    qtbot.waitUntil(control.popover.isVisible)

    assert control.popover.row() is hide.parameters
    assert hide.parameters.notice.isVisible()
    assert hide.parameters.notice.messages() == ("bad.csprofile is not a CipherStitch profile.",)
    assert hide.options().settings == Settings()


def test_a_keyfile_chosen_in_its_popover_only_updates_the_token(
    qtbot: QtBot, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hide = window.hide_page
    control = hide.option_control
    key = tmp_path / "key.bin"
    service.new_keyfile(key)
    _dialog_chooses(monkeypatch, key)
    _shown(qtbot, window)
    token = control.line.button("keyfile")
    token.click()
    hide.keyfile.chip.change_requested.emit()
    qtbot.wait(20)  # a reopening would have happened by now

    assert not control.popover.isVisible()
    assert token.text() == "Keyfile"
    assert hide.options().keyfile == key
