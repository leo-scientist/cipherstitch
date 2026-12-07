"""The Keys menu and sheet: a new key pair made on the worker, a public key got back from a
private key, *Make a key pair…* on the Reveal page, the window around the sheet, and nothing
kept once it closes. The public key's card is tested in test_gui_key_card.py."""

import json
import stat
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6")

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLineEdit
from pytestqt.qtbot import QtBot

from cipherstitch import service
from cipherstitch.catalog import CarrierKind
from cipherstitch.errors import OperationCancelledError, WeakPasswordError
from cipherstitch.gui import file_dialogs
from cipherstitch.gui.main_window import GET_PUBLIC_KEY_BACK, NEW_KEY_PAIR, MainWindow
from cipherstitch.gui.pages import keys_control
from cipherstitch.gui.pages.reveal_secret import MINE
from cipherstitch.gui.pages.reveal_status import COULDNT_UNLOCK
from cipherstitch.gui.widgets.common import display_path, media_folder
from cipherstitch.gui.widgets.key_sheet import (
    CREATE,
    CREATING,
    GET_BACK,
    LOSS_WARNING,
    NEW_PAIR,
    PAIR_CREATED,
    UNLOCK,
)
from cipherstitch.gui.widgets.recipient import elided_key, spelled
from cipherstitch.params.settings import Settings
from cipherstitch.recipients import keys

from .conftest import ImageFactory
from .gui_support import (
    STRONG,
    argon2_runs,
    dialogs_choose,
    isolated_session,
    new_window,
    type_passphrase,
)

FAIR = "cat-river"  # fair, under Research's default of strong
STRONG_NOT_VERY = "harbour lanterns"  # strong, under Standard's very strong


@pytest.fixture(autouse=True)
def session(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    isolated_session(monkeypatch, tmp_path)


@pytest.fixture(autouse=True)
def quits(monkeypatch: pytest.MonkeyPatch) -> list[None]:
    """The app's quit requests, recorded instead of ending the test's event loop."""
    requests: list[None] = []
    monkeypatch.setattr(QApplication, "quit", lambda: requests.append(None))

    return requests


@pytest.fixture
def window(qtbot: QtBot, tmp_path: Path) -> MainWindow:
    window = new_window(qtbot, tmp_path)
    window.show()

    return window


@pytest.fixture
def shown(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    """The files *Show in Finder* showed."""
    files: list[Path] = []
    monkeypatch.setattr(keys_control, "show_in_folder", files.append)

    return files


def _is_covered(window: MainWindow) -> bool:
    controls = (window.mode, window.keys_button, window.research_switch, window.pages)

    return not any(control.isEnabled() for control in controls)


@pytest.mark.parametrize("is_research", [False, True])
def test_the_keys_menu_opens_the_sheet_in_both_modes(window: MainWindow, is_research: bool) -> None:
    sheet = window.key_sheet

    if is_research:
        window.research_switch.click()

    assert window.keys_button.text() == "Keys"
    assert window.keys_button.menu() is window.keys_menu
    assert [action.text() for action in window.keys_menu.actions()] == [
        NEW_KEY_PAIR,
        GET_PUBLIC_KEY_BACK,
    ]
    assert NEW_KEY_PAIR == "New key pair…"
    assert GET_PUBLIC_KEY_BACK == "Get a public key back…"

    window.new_key_pair.trigger()

    assert sheet.isVisible()
    assert sheet.geometry() == window._root.rect()
    assert sheet.heading.text() == NEW_PAIR
    assert sheet.primary.text() == CREATE
    assert not sheet.primary.isEnabled()
    assert sheet.cancel.isVisible()
    assert not sheet.done.isVisible()
    assert sheet.new_form.isVisible()
    assert not sheet.back_form.isVisible()
    assert window.focusWidget() is sheet.passphrase.line_edit
    assert _is_covered(window)
    assert window._is_busy()  # a file dropped meanwhile waits

    QTest.keyClick(sheet.passphrase.line_edit, Qt.Key.Key_Escape)

    assert not sheet.isVisible()
    assert not _is_covered(window)
    assert window.focusWidget() is window.keys_button
    assert window.research_switch.isChecked() is is_research

    window.get_public_key_back.trigger()

    assert sheet.heading.text() == GET_BACK
    assert sheet.primary.text() == UNLOCK
    assert sheet.back_form.isVisible()
    assert not sheet.new_form.isVisible()
    assert window.focusWidget() is sheet.private_key.open_button
    assert sheet.private_key.empty_actions.count() == 1  # Open… only: no Make a key pair

    sheet.cancel.click()

    assert not sheet.isVisible()
    assert window.focusWidget() is window.keys_button

    window.resize(window.width(), window.height() + 40)
    window.new_key_pair.trigger()

    assert sheet.geometry() == window._root.rect()


def test_a_key_pair_is_made_on_the_worker(
    qtbot: QtBot,
    window: MainWindow,
    tmp_path: Path,
    shown: list[Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The name typed without its suffix gets it; the Argon2id run is never on the UI thread;
    the card shows the key's fingerprint and its text cut; the passphrase is gone."""
    sheet = window.key_sheet
    asked = dialogs_choose(monkeypatch, tmp_path / "kit")
    derivations = argon2_runs(monkeypatch)
    window.new_key_pair.trigger()
    type_passphrase(window, STRONG)
    sheet.passphrase.line_edit.visibility_toggle.setChecked(True)  # masked text has no undo

    assert sheet.primary.isEnabled()

    QTest.keyClick(sheet.passphrase.repeat_edit, Qt.Key.Key_Return)
    qtbot.waitUntil(lambda: sheet.done.isVisible(), timeout=20000)
    path = tmp_path / "kit.cskey"
    caption, suggested, filters, selected = asked[0]

    assert caption == "Save your private key"
    assert Path(suggested).parent == media_folder(CarrierKind.DOCUMENT)
    assert Path(suggested).name.startswith("my-key")
    assert Path(suggested).suffix == ".cskey"
    assert filters == selected == "Private keys (*.cskey)"
    assert derivations == [False]  # one Argon2id run, on the worker
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    key = service.unlock_private_key(path, STRONG).public_key()
    card = sheet.card

    assert card.key() == key
    assert sheet.heading.text() == PAIR_CREATED
    assert not sheet.cancel.isVisible()
    assert not sheet.primary.isVisible()
    assert card.fingerprint.text() == key.fingerprint
    assert card.fingerprint.property("role") == "fingerprintLarge"
    assert card.fingerprint.accessibleName() == f"Fingerprint {spelled(key.fingerprint)}"
    assert card.key_text.text() == elided_key(key)
    assert key.text not in card.key_text.text()
    assert not card.pq_tag.isVisibleTo(card)  # a classical key
    assert sheet.saved.text() == f"Private key saved to {display_path(path)}"
    assert sheet.warning.messages() == (LOSS_WARNING.format(file="kit.cskey"),)
    assert sheet.warning.messages() == (
        "Lose kit.cskey or its passphrase, and nobody can open the files sent to you.",
    )
    assert window.focusWidget() is card.copy_button

    for edit in (sheet.passphrase.line_edit, sheet.passphrase.repeat_edit):
        assert edit.text() == ""
        assert not edit.isUndoAvailable()  # Cmd+Z can't bring it back

    sheet.show_button.click()

    assert shown == [path]

    sheet.done.click()

    assert not sheet.isVisible()
    assert card.key() is None
    assert window.focusWidget() is window.keys_button


def test_the_sheet_is_busy_while_the_key_is_made_and_the_window_waits_for_it(
    qtbot: QtBot,
    window: MainWindow,
    tmp_path: Path,
    quits: list[None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The form can't change and the sheet can't close while the key is derived. A window
    closed meanwhile hides at once and quits once the job has ended: the key is saved whole,
    and nobody sees its card."""
    sheet = window.key_sheet
    started, resume = threading.Event(), threading.Event()
    create = service.new_private_key

    def slow_create(*args: object, **kwargs: object) -> keys.PrivateKey:
        started.set()
        resume.wait(timeout=5)

        return create(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(service, "new_private_key", slow_create)
    path = tmp_path / "kit.cskey"
    dialogs_choose(monkeypatch, path)
    window.new_key_pair.trigger()
    type_passphrase(window, STRONG)
    sheet.primary.click()
    qtbot.waitUntil(started.is_set)

    assert sheet.primary.text() == CREATING
    assert not sheet.primary.isEnabled()
    assert not sheet.cancel.isEnabled()
    assert not sheet.new_form.isEnabled()

    QTest.keyClick(sheet, Qt.Key.Key_Escape)
    sheet.dismiss()

    assert sheet.isVisible()

    window.close()

    assert window.isHidden()
    assert window.keys.has_tasks()
    assert quits == []

    resume.set()
    qtbot.waitUntil(lambda: quits == [None], timeout=20000)

    assert not window.keys.has_tasks()
    assert path.stat().st_size == keys.FILE_SIZE
    assert service.unlock_private_key(path, STRONG).kind is keys.Kind.CLASSICAL
    assert sheet.card.key() is None  # the outcome of a cancelled job is dropped
    assert sheet.passphrase.text() == ""


def test_a_job_cancelled_before_it_starts_writes_nothing(tmp_path: Path) -> None:
    passphrases: list[str] = []
    job = keys_control._PassphraseJob("Creating", passphrases.append, STRONG)  # type: ignore[arg-type]

    def cancelled(_index: int, _count: int, _text: str) -> None:
        raise OperationCancelledError("Cancelled")

    with pytest.raises(OperationCancelledError):
        job(cancelled)

    assert passphrases == []

    job(lambda *_args: None)

    assert passphrases == [STRONG]
    assert job._passphrase == ""  # let go of as it started


def test_the_passphrase_follows_the_modes_minimum(
    qtbot: QtBot, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sheet = window.key_sheet
    field = sheet.passphrase
    window.new_key_pair.trigger()
    type_passphrase(window, STRONG_NOT_VERY)

    assert field.strength_label.text() == "Strong. Standard needs very strong"
    assert "Standard mode requires a very strong passphrase" in field.strength_label.toolTip()
    assert not sheet.primary.isEnabled()

    QTest.keyClick(field.repeat_edit, Qt.Key.Key_Return)  # not ready: nothing runs

    assert not window.keys.has_tasks()

    type_passphrase(window, STRONG, "something else")

    assert field.strength_label.text() == "The passphrases don't match"
    assert not sheet.primary.isEnabled()

    field.suggest_action.trigger()

    assert field.line_edit.text() == field.repeat_edit.text() != ""
    assert field.strength_label.text().startswith("Write this passphrase down")
    assert sheet.primary.isEnabled()

    sheet.cancel.click()
    window.research_switch.click()
    window.new_key_pair.trigger()

    assert field.text() == ""  # emptied when the sheet closed
    assert not field.line_edit.visibility_toggle.isChecked()  # the dice showed it

    type_passphrase(window, STRONG_NOT_VERY)

    assert field.strength_label.text() == "Strong · Argon2id"
    assert sheet.primary.isEnabled()

    type_passphrase(window, FAIR)

    assert field.strength_label.text() == "Fair. Needs strong"
    assert not sheet.primary.isEnabled()

    sheet.cancel.click()
    window.hide_page.set_settings(Settings.of({"crypto.minpw": 2}))  # Hide's parameters
    window.new_key_pair.trigger()
    type_passphrase(window, FAIR)

    assert field.strength_label.text() == "Fair · Argon2id"

    path = tmp_path / "fair.cskey"
    dialogs_choose(monkeypatch, path)
    sheet.primary.click()
    qtbot.waitUntil(lambda: sheet.done.isVisible(), timeout=20000)

    assert service.unlock_private_key(path, FAIR).public_key() == sheet.card.key()


def test_a_passphrase_the_service_refuses_shows_its_reason(
    qtbot: QtBot, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sheet = window.key_sheet
    reason = "Standard mode needs a very strong passphrase. Try a few uncommon words"

    def refused(*_args: object, **_kwargs: object) -> keys.PrivateKey:
        raise WeakPasswordError(reason)

    monkeypatch.setattr(service, "new_private_key", refused)
    dialogs_choose(monkeypatch, tmp_path / "kit.cskey")
    window.new_key_pair.trigger()
    type_passphrase(window, STRONG)
    sheet.primary.click()
    qtbot.waitUntil(lambda: sheet.problem.isVisible())

    assert sheet.problem.messages() == (f"{reason}.",)
    assert sheet.primary.text() == CREATE
    assert sheet.primary.isEnabled()
    assert sheet.new_form.isEnabled()
    assert sheet.passphrase.text() == STRONG  # kept, to be changed
    assert window.focusWidget() is sheet.passphrase.line_edit  # lost while busy otherwise

    sheet.passphrase.line_edit.setText(STRONG + "!")

    assert not sheet.problem.isVisible()  # an edit clears it

    QTest.keyClick(sheet.passphrase.line_edit, Qt.Key.Key_Escape)

    assert not sheet.isVisible()


def test_an_existing_file_is_never_replaced(
    qtbot: QtBot, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The dialog may have offered to replace it: the sheet keeps the form with the reason,
    and *Create…* asks again. A link to nothing counts as taken too, and so does a file made
    while the key was derived."""
    sheet = window.key_sheet
    existing = tmp_path / "kit.cskey"
    existing.write_bytes(b"mine")
    link = tmp_path / "link.cskey"
    link.symlink_to(tmp_path / "nowhere")
    late = tmp_path / "late.cskey"
    asked = dialogs_choose(monkeypatch, existing, link, late)
    derivations = argon2_runs(monkeypatch)
    window.new_key_pair.trigger()
    type_passphrase(window, STRONG)
    sheet.primary.click()

    assert sheet.problem.messages() == (
        f"kit.cskey already exists in {display_path(tmp_path)}. CipherStitch never replaces "
        "a file, so choose another name.",
    )
    assert existing.read_bytes() == b"mine"
    assert derivations == []
    assert sheet.new_form.isVisible()

    sheet.primary.click()

    assert len(asked) == 2
    assert sheet.problem.messages()[0].startswith("link.cskey already exists in ")
    assert not link.exists()

    create = service.new_private_key

    def made_meanwhile(path: Path, *args: object, **kwargs: object) -> keys.PrivateKey:
        path.write_bytes(b"theirs")

        return create(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(service, "new_private_key", made_meanwhile)
    sheet.primary.click()
    qtbot.waitUntil(lambda: sheet.primary.text() == CREATE and sheet.problem.isVisible())

    assert sheet.problem.messages()[0].startswith("late.cskey already exists in ")
    assert late.read_bytes() == b"theirs"


def test_a_public_key_is_got_back_from_the_private_key(
    qtbot: QtBot, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A wrong passphrase stops at the unlock, as on Reveal; the right one shows the card,
    without the saved line and the warning. The private key itself is never kept."""
    path = tmp_path / "kit.cskey"
    key = service.new_private_key(path, STRONG).public_key()
    sheet = window.key_sheet
    field = sheet.private_key
    asked = dialogs_choose(monkeypatch, path)
    derivations = argon2_runs(monkeypatch)
    window.get_public_key_back.trigger()

    assert not sheet.primary.isEnabled()

    field.open_button.click()

    assert asked == [("Open your private key", "", "Private keys (*.cskey)")]
    assert field.path() == path
    assert window.focusWidget() is field.passphrase
    assert not sheet.primary.isEnabled()  # no passphrase yet

    field.passphrase.setText("not the passphrase")
    QTest.keyClick(field.passphrase, Qt.Key.Key_Return)
    qtbot.waitUntil(lambda: sheet.problem.isVisible(), timeout=20000)

    assert derivations == [False]
    assert sheet.problem.messages() == (COULDNT_UNLOCK.format(name="kit.cskey"),)
    assert sheet.problem.messages() == (
        "Couldn't unlock kit.cskey. Wrong passphrase, or not a CipherStitch private key.",
    )
    assert field.passphrase.property("error") is True
    assert field.passphrase.text() == "not the passphrase"  # stays, to be fixed
    assert sheet.back_form.isVisible()
    assert window.focusWidget() is field.passphrase  # lost while busy otherwise

    field.passphrase.setText(STRONG)
    field.passphrase.visibility_toggle.setChecked(True)  # masked text has no undo

    assert not sheet.problem.isVisible()
    assert not field.passphrase.property("error")

    sheet.primary.click()
    qtbot.waitUntil(lambda: sheet.done.isVisible(), timeout=20000)

    assert derivations == [False, False]
    assert sheet.card.key() == key
    assert sheet.card.fingerprint.text() == key.fingerprint
    assert sheet.heading.text() == GET_BACK
    assert not sheet.saved_row.isVisible()
    assert not sheet.warning.isVisible()
    assert field.key() is None  # never unlocked into the field
    assert field.passphrase.text() == ""
    assert not field.passphrase.isUndoAvailable()

    QTest.keyClick(sheet.card.copy_button, Qt.Key.Key_Escape)

    assert not sheet.isVisible()
    assert sheet.card.key() is None
    assert field.path() is None


def test_a_key_file_gone_since_it_was_chosen_says_so(
    qtbot: QtBot, window: MainWindow, tmp_path: Path
) -> None:
    path = tmp_path / "kit.cskey"
    service.new_private_key(path, STRONG)
    sheet = window.key_sheet
    window.get_public_key_back.trigger()
    sheet.private_key.set_file(path)
    sheet.private_key.passphrase.setText(STRONG)
    path.unlink()
    sheet.primary.click()
    qtbot.waitUntil(lambda: sheet.problem.isVisible(), timeout=20000)

    assert sheet.problem.messages() == ("Can't read kit.cskey: No such file or directory.",)
    assert not sheet.private_key.passphrase.property("error")
    assert window.focusWidget() is sheet.private_key.passphrase  # lost while busy otherwise

    QTest.keyClick(sheet.private_key.passphrase, Qt.Key.Key_Escape)

    assert not sheet.isVisible()


def test_make_a_key_pair_on_reveal_opens_the_sheet(window: MainWindow) -> None:
    reveal = window.reveal_page
    make = reveal.make_key_pair
    window.mode.set_value("reveal")
    reveal.unlock.button(MINE).click()

    assert make.text() == "Make a key pair…"
    first = reveal.private_key.empty_actions.itemAt(0)

    assert first is not None
    assert first.widget() is make
    assert make.isVisibleTo(reveal)

    make.click()

    assert window.key_sheet.isVisible()
    assert window.key_sheet.heading.text() == NEW_PAIR
    assert not make.isEnabled()  # covered

    window.key_sheet.cancel.click()

    assert window.focusWidget() is make


def test_passphrases_are_emptied_without_undo_when_the_sheet_closes(
    window: MainWindow, tmp_path: Path
) -> None:
    """Each passphrase is masked again, then checked with the text shown: a masked field
    reports no undo, but keeps its history, which showing the text would bring back."""
    path = tmp_path / "kit.cskey"
    service.new_private_key(path, STRONG)
    sheet = window.key_sheet
    phrase = sheet.private_key.passphrase
    window.new_key_pair.trigger()
    type_passphrase(window, STRONG)
    sheet.passphrase.line_edit.visibility_toggle.setChecked(True)
    sheet.cancel.click()

    assert sheet.passphrase.line_edit.echoMode() == QLineEdit.EchoMode.Password

    sheet.passphrase.line_edit.visibility_toggle.setChecked(True)

    for edit in (sheet.passphrase.line_edit, sheet.passphrase.repeat_edit):
        assert edit.text() == ""
        assert edit.echoMode() == edit.EchoMode.Normal
        assert not edit.isUndoAvailable()

    window.get_public_key_back.trigger()
    sheet.private_key.set_file(path)
    phrase.setText(STRONG)
    phrase.visibility_toggle.setChecked(True)
    QTest.keyClick(phrase, Qt.Key.Key_Escape)

    assert phrase.echoMode() == QLineEdit.EchoMode.Password  # the next one starts masked

    phrase.visibility_toggle.setChecked(True)

    assert sheet.private_key.path() is None
    assert phrase.text() == ""
    assert not phrase.isUndoAvailable()

    window.get_public_key_back.trigger()
    sheet.private_key.set_file(path)
    sheet.private_key.passphrase.setText(STRONG)
    window.close()  # the window forgets what the sheet holds too

    assert sheet.private_key.passphrase.text() == ""
    assert sheet.private_key.path() is None


def test_a_profile_opened_while_the_sheet_is_open_waits_for_it(
    window: MainWindow, tmp_path: Path
) -> None:
    profile = tmp_path / "fast.csprofile"
    document = {"format": "cipherstitch-profile", "version": 1, "defaults": 1}
    profile.write_text(json.dumps({**document, "params": {"stc.h": 4}}), encoding="utf-8")
    window.new_key_pair.trigger()
    window.open_profile(profile)

    assert window.mode.value() == "hide"  # the sheet covers the mode control
    assert not window.research_switch.isChecked()

    window.key_sheet.cancel.click()

    assert window.mode.value() == "reveal"
    assert window.research_switch.isChecked()
    assert window.reveal_page.research_reveal().settings == Settings.of({"stc.h": 4})


def test_a_cancelled_dialog_or_an_unexpected_error_leaves_the_form(
    qtbot: QtBot, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sheet = window.key_sheet
    key = service.new_private_key(tmp_path / "kit.cskey", STRONG).public_key()
    cancelled = SimpleNamespace(getSaveFileName=lambda *_args: ("", ""))
    monkeypatch.setattr(file_dialogs, "QFileDialog", cancelled)
    window.new_key_pair.trigger()
    type_passphrase(window, STRONG)
    sheet.primary.click()

    assert not window.keys.has_tasks()
    assert not sheet.problem.isVisible()
    assert sheet.passphrase.text() == STRONG

    def broken(*_args: object, **_kwargs: object) -> keys.PrivateKey:
        raise RuntimeError("boom")

    monkeypatch.setattr(service, "new_private_key", broken)
    dialogs_choose(monkeypatch, tmp_path / "new.cskey")
    sheet.primary.click()
    qtbot.waitUntil(lambda: sheet.problem.isVisible())

    assert sheet.problem.messages() == ("Unexpected error: boom.",)

    monkeypatch.setattr(service, "unlock_private_key", broken)
    path = tmp_path / "mine.cskey"
    path.write_bytes(bytes(keys.FILE_SIZE))
    sheet.cancel.click()
    window.get_public_key_back.trigger()
    sheet.private_key.set_file(path)
    sheet.private_key.passphrase.setText(STRONG)
    sheet.primary.click()
    qtbot.waitUntil(lambda: sheet.problem.isVisible())

    assert sheet.problem.messages() == ("Unexpected error: boom.",)
    assert not sheet.private_key.passphrase.property("error")
    assert sheet.back_form.isVisible()

    sheet.show_got_back(key, tmp_path / "kit.cskey")
    monkeypatch.setattr(file_dialogs, "QFileDialog", cancelled)
    sheet.card.save_button.click()

    assert sheet.card.save_button.text() == "Save .cspub…"
    assert not (tmp_path / "kit.cspub").exists()


def test_keys_waits_while_a_page_works(
    qtbot: QtBot,
    window: MainWindow,
    tmp_path: Path,
    make_image: ImageFactory,
    secret_file: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The sheet would cover the footer's Cancel: Keys is off until the work ends."""
    resume = threading.Event()

    def slow_hide(*args: object) -> None:
        report = args[-1]
        assert callable(report)
        report(0, 2, "Embedding")
        resume.wait(timeout=5)
        report(1, 2, "Writing PNG")

    monkeypatch.setattr(service, "hide", slow_hide)
    hide = window.hide_page
    hide.set_carrier_file(make_image(size=(320, 240)))
    hide.set_payload_file(secret_file)
    hide.password.line_edit.setText(STRONG)
    hide.password.repeat_edit.setText(STRONG)
    hide.footer.primary.click()
    qtbot.waitUntil(lambda: hide.footer.step_label.text() == "Embedding")

    assert not window.keys_button.isEnabled()

    resume.set()
    qtbot.waitUntil(lambda: not hide.footer.is_working, timeout=20000)

    assert window.keys_button.isEnabled()

    window.new_key_pair.trigger()  # a sheet covers it, then gives it back

    assert not window.keys_button.isEnabled()

    window.key_sheet.cancel.click()

    assert window.keys_button.isEnabled()
