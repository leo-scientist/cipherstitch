"""The public key's card in the Keys sheet: *Copy*, the app's only clipboard write, and
*Save .cspub…*, which never replaces a file."""

from pathlib import Path

import pytest

pytest.importorskip("PySide6")

from PySide6.QtGui import QGuiApplication
from pytestqt.qtbot import QtBot

from cipherstitch import service
from cipherstitch.gui.main_window import MainWindow
from cipherstitch.gui.pages import keys_control
from cipherstitch.gui.widgets.common import display_path
from cipherstitch.gui.widgets.key_card import COPIED, SAVED

from .gui_support import (
    STRONG,
    clipboard_kept,
    created_key_pair,
    dialogs_choose,
    isolated_session,
    new_window,
)


@pytest.fixture(autouse=True)
def session(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    isolated_session(monkeypatch, tmp_path)


@pytest.fixture
def window(qtbot: QtBot, tmp_path: Path) -> MainWindow:
    window = new_window(qtbot, tmp_path)
    window.show()

    return window


def test_copy_writes_exactly_the_public_key_text(
    qtbot: QtBot, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dialogs_choose(monkeypatch, tmp_path / "kit.cskey")
    key = created_key_pair(qtbot, window, tmp_path / "kit.cskey")
    card = window.key_sheet.card
    clipboard = QGuiApplication.clipboard()
    clipboard.setText("left on the clipboard")
    card.copy_button.click()

    assert clipboard.text() == key.text
    assert card.copy_button.text() == COPIED
    assert service.read_public_key(clipboard.text()) == key


def test_nothing_else_ever_writes_the_clipboard(
    qtbot: QtBot,
    window: MainWindow,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Making a pair, saving the public key, getting it back and closing: never a copy."""
    path = tmp_path / "kit.cskey"
    dialogs_choose(monkeypatch, path, tmp_path / "kit.cspub", path)
    monkeypatch.setattr(keys_control, "show_in_folder", lambda _path: None)
    sheet = window.key_sheet

    with clipboard_kept(monkeypatch):
        created_key_pair(qtbot, window, path)
        sheet.card.save_button.click()
        sheet.show_button.click()
        sheet.done.click()
        window.get_public_key_back.trigger()
        sheet.private_key.open_button.click()
        sheet.private_key.passphrase.setText(STRONG)
        sheet.primary.click()
        qtbot.waitUntil(lambda: sheet.done.isVisible(), timeout=20000)
        sheet.done.click()

    assert (tmp_path / "kit.cspub").exists()


def test_save_cspub_never_replaces_a_file(
    qtbot: QtBot, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The private key's name with .cspub is suggested; a name typed without the suffix gets
    it; a taken path or a missing folder keeps the button as it was, with the reason."""
    path = tmp_path / "kit.cskey"
    asked = dialogs_choose(
        monkeypatch,
        path,
        tmp_path / "kit",
        tmp_path / "kit.cspub",
        tmp_path / "gone" / "anna.cspub",
    )
    key = created_key_pair(qtbot, window, path)
    card = window.key_sheet.card
    card.save_button.click()

    assert asked[1] == (
        "Save your public key",
        str(tmp_path / "kit.cspub"),
        "Public keys (*.cspub)",
        "Public keys (*.cspub)",
    )
    assert (tmp_path / "kit.cspub").read_text(encoding="ascii") == f"{key.text}\n"
    assert service.read_public_key(tmp_path / "kit.cspub") == key
    assert card.save_button.text() == SAVED
    assert not card.problem.isVisible()

    card.save_button.click()  # another copy: the next free name is suggested

    assert asked[2][1] == str(tmp_path / "kit-2.cspub")
    assert card.problem.messages() == (
        f"kit.cspub already exists in {display_path(tmp_path)}. CipherStitch never replaces "
        "a file, so choose another name.",
    )
    assert (tmp_path / "kit.cspub").read_text(encoding="ascii") == f"{key.text}\n"

    card.save_button.click()

    assert card.problem.messages() == ("Can't save anna.cspub: No such file or directory.",)
