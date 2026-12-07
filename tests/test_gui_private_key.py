"""Revealing with your private key on the Reveal page: the choice in *Unlock with*, the
private key field in its three states, unlocking on the worker as the reveal's first step,
the key kept for later reveals and forgotten again, the error block's key cases, the Options
that follow the choice and the drop zone for a .cskey file."""

import threading
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6")

from PySide6.QtCore import QMimeData, QPoint, QPointF, Qt, QUrl
from PySide6.QtGui import QDragEnterEvent, QDropEvent, QStandardItemModel
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QWidget
from pytestqt.qtbot import QtBot

from cipherstitch import catalog, kdf, payload, service
from cipherstitch.catalog import CipherId
from cipherstitch.errors import NoHiddenDataError
from cipherstitch.gui import file_dialogs
from cipherstitch.gui.main_window import MainWindow
from cipherstitch.gui.pages.reveal_options import KEY_CIPHER_NOTE, RevealChoices, reveal_tokens
from cipherstitch.gui.pages.reveal_page import KEY_UNENCRYPTED_WARNING, RevealPage
from cipherstitch.gui.pages.reveal_secret import GIVEN, MINE, NOT_WITH_A_KEY, KeyReveal
from cipherstitch.gui.pages.reveal_status import (
    ASK_THE_SENDER,
    COULDNT_UNLOCK,
    KEY_CANT_TELL,
    NOTHING_FOR_KEY,
    RESEARCH_HINT,
    STANDARD_HINT,
)
from cipherstitch.gui.widgets.drop_overlay import DropZone
from cipherstitch.gui.widgets.options import Token
from cipherstitch.gui.widgets.private_key import PrivateKeyField
from cipherstitch.gui.widgets.recipient import spelled
from cipherstitch.params.settings import Settings
from cipherstitch.recipients import keys

from .conftest import ImageFactory
from .gui_support import STRONG, clipboard_kept, isolated_session, new_window

KeyFile = tuple[Path, keys.PrivateKey]


@pytest.fixture(autouse=True)
def session(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    isolated_session(monkeypatch, tmp_path)


@pytest.fixture
def window(qtbot: QtBot, tmp_path: Path) -> MainWindow:
    window = new_window(qtbot, tmp_path)
    window.mode.set_value("reveal")

    return window


@pytest.fixture
def key_file(tmp_path: Path) -> KeyFile:
    """A private key file locked with ``STRONG``, and the key in it."""
    path = tmp_path / "me.cskey"

    return path, service.new_private_key(path, STRONG)


@pytest.fixture
def for_my_key(
    make_image: ImageFactory, secret_file: Path, key_file: KeyFile, tmp_path: Path
) -> Path:
    """``secret_file`` hidden in a picture for the key file's public key, in Standard mode."""
    public = tmp_path / "me.cspub"
    service.save_public_key(public, key_file[1].public_key())
    hidden = tmp_path / "for-me.png"
    service.hide_file(make_image(size=(320, 240)), secret_file, hidden, recipient=public)

    return hidden


def _with_key(window: MainWindow) -> None:
    window.reveal_page.unlock.button(MINE).click()


def _token_ids(page: RevealPage) -> list[str]:
    return [token.id for token in page.option_control.line.tokens()]


def _derivations(monkeypatch: pytest.MonkeyPatch) -> list[bool]:
    """Every Argon2id run from now on, as whether it ran on the UI thread."""
    on_ui_thread: list[bool] = []
    derive = kdf.master_key

    def recorded(
        password: str,
        salt: bytes,
        profile: kdf.Profile | None = None,
        keyfile_key: bytes | None = None,
    ) -> bytes:
        on_ui_thread.append(threading.current_thread() is threading.main_thread())

        return derive(password, salt, profile, keyfile_key)

    monkeypatch.setattr(kdf, "master_key", recorded)

    return on_ui_thread


def _steps(monkeypatch: pytest.MonkeyPatch, page: RevealPage) -> list[str]:
    shown: list[str] = []
    monkeypatch.setattr(page.footer, "show_step", lambda _i, _n, text: shown.append(text))

    return shown


def _open_dialog_chooses(monkeypatch: pytest.MonkeyPatch, path: Path) -> list[tuple[str, ...]]:
    """Every open dialog picks ``path``, through ``file_dialogs``; what each was asked."""
    asked: list[tuple[str, ...]] = []

    def open_file(_parent: QWidget, *args: str) -> tuple[str, str]:
        asked.append(args)

        return str(path), ""

    monkeypatch.setattr(file_dialogs, "QFileDialog", SimpleNamespace(getOpenFileName=open_file))

    return asked


def _revealed(qtbot: QtBot, page: RevealPage, start: Callable[[], None]) -> None:
    start()
    qtbot.waitUntil(lambda: not page.footer.is_working, timeout=20000)


def test_the_cards_choose_the_side_and_both_inputs_stay(
    window: MainWindow, make_image: ImageFactory, key_file: KeyFile
) -> None:
    reveal = window.reveal_page
    field = reveal.private_key
    reveal.set_carrier_file(make_image())
    reveal.password.setText("typed")

    assert reveal.unlock.value() == GIVEN
    assert reveal.password_step.title.text() == "Unlock with"
    assert reveal.password.isVisibleTo(reveal)
    assert not field.isVisibleTo(reveal)

    _with_key(window)

    assert not reveal.password.isVisibleTo(reveal)
    assert field.empty_chip.isVisibleTo(reveal)
    assert not field.passphrase.isVisibleTo(reveal)
    assert reveal.footer.status_text.text() == "Open your private key"
    assert not reveal.footer.primary.isEnabled()
    assert not reveal.password_step.is_done()

    field.set_file(key_file[0])

    assert field.locked_chip.isVisibleTo(reveal)
    assert field.locked_chip.meta.text().startswith("me.cskey · ")
    assert field.locked_chip.meta.text().endswith(" · locked")
    assert field.passphrase.isVisibleTo(reveal)
    assert reveal.footer.status_text.text() == "Enter the passphrase of your private key"
    assert not reveal.footer.primary.isEnabled()

    field.passphrase.setText(STRONG)

    assert reveal.footer.status_text.text() == "Ready"
    assert reveal.footer.primary.isEnabled()
    assert not reveal.password_step.is_done()  # only once unlocked

    reveal.unlock.button(GIVEN).click()

    assert reveal.password.text() == "typed"  # kept while the key showed
    assert reveal.password_step.is_done()

    _with_key(window)

    assert field.path() == key_file[0]  # kept while the password showed
    assert field.passphrase.text() == ""  # the password locks the key again
    assert field.locked_chip.isVisibleTo(reveal)


def test_a_file_that_isnt_a_private_key_is_refused_at_once(
    window: MainWindow,
    make_image: ImageFactory,
    key_file: KeyFile,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No passphrase is asked for and no key derived: its size gives it away."""
    reveal = window.reveal_page
    field = reveal.private_key
    photo = make_image("photo.png")
    asked = _open_dialog_chooses(monkeypatch, photo)
    derivations = _derivations(monkeypatch)
    _with_key(window)
    field.open_button.click()

    assert asked == [("Open your private key", "", "Private keys (*.cskey)")]
    assert derivations == []
    assert field.path() is None
    assert field.empty_chip.isVisibleTo(reveal)
    assert field.problem.messages() == ("photo.png isn't a CipherStitch private key.",)

    reveal.set_private_key_file(tmp_path / "gone.cskey")

    assert field.problem.messages() == ("Can't read gone.cskey: No such file or directory.",)

    field.set_file(key_file[0])
    field.set_unlocked(key_file[1])
    field.set_file(photo)  # one that isn't a key leaves an unlocked key as it was

    assert field.key() == key_file[1]
    assert field.problem.isVisibleTo(reveal)

    field.set_file(key_file[0])

    assert not field.problem.isVisibleTo(reveal)
    assert field.key() is None  # a key file chosen again is locked


def test_a_reveal_unlocks_on_the_worker_and_the_key_stays_unlocked(
    qtbot: QtBot,
    window: MainWindow,
    for_my_key: Path,
    key_file: KeyFile,
    secret_file: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reveal = window.reveal_page
    field = reveal.private_key
    path, key = key_file
    reveal.set_carrier_file(for_my_key)
    _with_key(window)
    field.set_file(path)
    field.passphrase.setText(STRONG)
    derivations = _derivations(monkeypatch)
    steps = _steps(monkeypatch, reveal)
    _revealed(qtbot, reveal, lambda: QTest.keyClick(field.passphrase, Qt.Key.Key_Return))

    assert derivations == [False]  # one Argon2id run, not on the UI thread
    assert steps[0] == "Unlocking the private key"
    assert reveal.result_card.isVisibleTo(reveal)
    assert reveal.footer.status_text.text() == "Revealed"
    assert " · classical key exchange · " in reveal.result_card.details.text()
    assert (tmp_path / "out" / secret_file.name).read_bytes() == secret_file.read_bytes()
    assert field.key() == key
    assert field.unlocked_chip.isVisibleTo(reveal)
    assert field.unlocked_chip.property("unlocked") is True
    assert field.unlocked_chip.fingerprint.text() == key.public_key().fingerprint
    assert field.unlocked_chip.source.text() == "· me.cskey · unlocked"
    assert not field.locked_chip.isVisibleTo(reveal)
    assert not field.passphrase.isVisibleTo(reveal)
    assert field.passphrase.text() == ""
    assert not field.passphrase.isUndoAvailable()  # Cmd+Z can't bring it back
    assert reveal.password_step.is_done()

    again = tmp_path / "again"
    reveal.set_output_dir(again)
    steps.clear()
    _revealed(qtbot, reveal, reveal.footer.primary.click)

    assert derivations == [False]  # not asked, not unlocked again
    assert list(dict.fromkeys(steps)) == ["Trying every method", "Decrypting and verifying"]
    assert (again / secret_file.name).read_bytes() == secret_file.read_bytes()


def test_a_research_reveal_with_the_key_unlocks_it_first(
    qtbot: QtBot,
    window: MainWindow,
    make_image: ImageFactory,
    secret_file: Path,
    key_file: KeyFile,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reveal = window.reveal_page
    path, key = key_file
    public = tmp_path / "me.cspub"
    service.save_public_key(public, key.public_key())
    hidden = tmp_path / "research.png"
    service.hide_file(make_image(), secret_file, hidden, research=True, recipient=public)
    window.research_switch.click()
    reveal.set_carrier_file(hidden)
    _with_key(window)
    reveal.set_private_key_file(path)
    reveal.private_key.passphrase.setText(STRONG)
    steps = _steps(monkeypatch, reveal)
    _revealed(qtbot, reveal, reveal.footer.primary.click)

    # The last step is reported once more just before saving.
    assert list(dict.fromkeys(steps)) == [
        "Unlocking the private key",
        "Extracting · LSB",
        "Decrypting · AES-256-GCM",
    ]
    assert (tmp_path / "out" / secret_file.name).read_bytes() == secret_file.read_bytes()


def test_a_wrong_passphrase_stops_at_the_unlock(
    qtbot: QtBot,
    window: MainWindow,
    for_my_key: Path,
    key_file: KeyFile,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reveal = window.reveal_page
    field = reveal.private_key
    reveal.set_carrier_file(for_my_key)
    _with_key(window)
    field.set_file(key_file[0])
    field.passphrase.setText("not the passphrase")
    steps = _steps(monkeypatch, reveal)
    _revealed(qtbot, reveal, reveal.footer.primary.click)

    assert steps == ["Unlocking the private key"]  # nothing else is tried
    assert reveal.error.isVisibleTo(reveal)
    assert reveal.error.title.text() == COULDNT_UNLOCK.format(name="me.cskey")
    assert reveal.error.title.text() == (
        "Couldn't unlock me.cskey. Wrong passphrase, or not a CipherStitch private key."
    )
    assert reveal.error.hints() == ()
    assert field.passphrase.property("error") is True
    assert not reveal.password.property("error")
    assert field.key() is None
    assert field.passphrase.text() == "not the passphrase"  # stays, to be fixed
    assert reveal.footer.status_text.text() == "Ready"
    assert list((tmp_path / "out").iterdir()) == []

    field.passphrase.setText(STRONG)  # typing clears it

    assert reveal.error.isHidden()
    assert not field.passphrase.property("error")


def test_nothing_found_for_the_key_names_its_fingerprint(
    qtbot: QtBot, window: MainWindow, make_image: ImageFactory, key_file: KeyFile
) -> None:
    """The key unlocked, so it stays unlocked: the file may be for another key."""
    reveal = window.reveal_page
    field = reveal.private_key
    path, key = key_file
    reveal.set_carrier_file(make_image())
    _with_key(window)
    field.set_file(path)
    field.passphrase.setText(STRONG)
    _revealed(qtbot, reveal, reveal.footer.primary.click)
    fingerprint = key.public_key().fingerprint

    assert reveal.error.title.text() == NOTHING_FOR_KEY == "Nothing found for this key."
    assert reveal.error.hints() == (
        KEY_CANT_TELL,
        ASK_THE_SENDER.format(fingerprint=fingerprint),
        STANDARD_HINT,
    )
    assert reveal.error.hints()[1] == (
        f"Ask the sender which fingerprint they used. Yours is {fingerprint}."
    )
    assert field.key() == key
    assert field.unlocked_chip.isVisibleTo(reveal)
    assert not field.passphrase.property("error")
    assert not reveal.password.property("error")

    window.research_switch.click()
    reveal._used_key = True
    reveal._inputs = (None, reveal.research_reveal())
    field.set_unlocked(key)
    reveal._on_failed(NoHiddenDataError("Hidden data is truncated"))

    assert reveal.error.title.text() == "Hidden data is truncated."
    assert reveal.error.hints() == ()

    reveal._on_failed(NoHiddenDataError(payload.KEY_NOT_FOUND_MESSAGE))

    assert reveal.error.hints()[-1] == RESEARCH_HINT


def _slow_unlock(monkeypatch: pytest.MonkeyPatch) -> tuple[threading.Event, threading.Event]:
    """Unlocking waits for the second event; the first is set once it has started."""
    started, resume = threading.Event(), threading.Event()
    unlock = service.unlock_private_key

    def slow(path: Path, passphrase: str) -> keys.PrivateKey:
        started.set()
        resume.wait(timeout=5)

        return unlock(path, passphrase)

    monkeypatch.setattr(service, "unlock_private_key", slow)

    return started, resume


def _unlocking(window: MainWindow, hidden: Path, key_file: KeyFile) -> KeyReveal:
    """A reveal of ``hidden`` with the key file, started and unlocking on the worker."""
    reveal = window.reveal_page
    reveal.set_carrier_file(hidden)
    _with_key(window)
    reveal.private_key.set_file(key_file[0])
    reveal.private_key.passphrase.setText(STRONG)
    reveal.footer.primary.click()
    job = reveal._unlocking
    assert isinstance(job, KeyReveal)

    return job


def test_a_cancelled_unlock_keeps_no_key(
    qtbot: QtBot,
    window: MainWindow,
    for_my_key: Path,
    key_file: KeyFile,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cancel returns to the form as it was. The page lets go of the abandoned job at once,
    and the job of its secrets, so the key it unlocks later reaches nobody: not Clear, not
    the Password card, not the next reveal's outcome."""
    reveal = window.reveal_page
    field = reveal.private_key
    started, resume = _slow_unlock(monkeypatch)
    job = _unlocking(window, for_my_key, key_file)
    qtbot.waitUntil(started.is_set)  # unlocking, on the worker

    assert reveal.footer.is_working
    assert job._key_file is None  # the passphrase went as unlocking began

    reveal.footer.cancel_requested.emit()

    assert reveal._unlocking is None

    resume.set()
    qtbot.waitUntil(lambda: not reveal.has_tasks())

    assert (job.key, job._key_file) == (None, None)  # the job holds no secret
    assert field.key() is None
    assert field.passphrase.text() == STRONG
    assert reveal.footer.status_text.text() == "Ready"

    button = field.locked_chip.button
    assert button is not None
    button.click()  # Clear

    assert reveal._unlocking is None

    field.set_file(key_file[0])
    reveal.unlock.button(GIVEN).click()

    assert reveal._unlocking is None

    _revealed(qtbot, reveal, reveal.footer.primary.click)  # nothing found with no password

    assert reveal.error.isVisibleTo(reveal)
    assert field.key() is None


@pytest.mark.parametrize("forget", ["research", "forget", "password"])
def test_a_key_forgotten_during_a_reveal_never_comes_back(
    qtbot: QtBot,
    window: MainWindow,
    for_my_key: Path,
    key_file: KeyFile,
    monkeypatch: pytest.MonkeyPatch,
    forget: str,
) -> None:
    """A Research switch, the window forgetting the key as it closes, or the Password card
    chosen by code (the form is disabled), while the key is being unlocked: the reveal goes
    on, but the key it unlocked is not kept."""
    reveal = window.reveal_page
    field = reveal.private_key
    started, resume = _slow_unlock(monkeypatch)
    _unlocking(window, for_my_key, key_file)
    qtbot.waitUntil(started.is_set)

    if forget == "research":
        window.research_switch.click()
    elif forget == "forget":
        reveal.forget_private_key()
    else:
        reveal.unlock.set_value(GIVEN)

    resume.set()
    qtbot.waitUntil(lambda: not reveal.has_tasks())

    assert reveal.result_card.isVisibleTo(reveal)  # the reveal itself went on
    assert field.key() is None
    assert reveal._unlocking is None


def test_a_plain_payload_found_with_the_key_is_warned_about(
    qtbot: QtBot,
    window: MainWindow,
    make_image: ImageFactory,
    secret_file: Path,
    key_file: KeyFile,
    tmp_path: Path,
) -> None:
    """A reveal with the key tries plain frames first: the card alone would read as if the
    key had opened the file."""
    reveal = window.reveal_page
    field = reveal.private_key
    plain = tmp_path / "plain.png"
    service.hide_file(make_image(size=(320, 240)), secret_file, plain, research=True)
    reveal.set_carrier_file(plain)
    _with_key(window)
    field.set_file(key_file[0])
    field.set_unlocked(key_file[1])
    _revealed(qtbot, reveal, reveal.footer.primary.click)

    assert reveal.result_card.isVisibleTo(reveal)
    assert reveal.result_warning.messages() == (KEY_UNENCRYPTED_WARNING,)
    assert reveal.result_warning.isVisibleTo(reveal)
    assert "integrity verified" not in reveal.result_card.details.text()
    assert "key exchange" not in reveal.result_card.details.text()


@pytest.mark.parametrize("forget", ["clear", "password", "research", "close"])
def test_the_unlocked_key_is_forgotten(
    qtbot: QtBot, window: MainWindow, key_file: KeyFile, forget: str
) -> None:
    reveal = window.reveal_page
    field = reveal.private_key
    path, key = key_file
    window.show()
    _with_key(window)
    field.set_file(path)
    field.set_unlocked(key)

    assert field.unlocked_chip.isVisibleTo(reveal)

    if forget == "clear":
        field.unlocked_chip.clear_button.click()
    elif forget == "password":
        reveal.unlock.button(GIVEN).click()
    elif forget == "research":
        window.research_switch.click()
    else:
        window.close()

    assert field.key() is None
    assert field.path() == (None if forget in {"clear", "close"} else path)
    assert not field.unlocked_chip.isVisibleTo(reveal)


def test_the_locked_chip_clears_and_the_focus_follows(
    qtbot: QtBot,
    window: MainWindow,
    key_file: KeyFile,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Choosing the file focuses its passphrase, and so does a click on the key card while it
    is locked; its clear button gives the focus to *Open…*."""
    reveal = window.reveal_page
    field = reveal.private_key
    _open_dialog_chooses(monkeypatch, key_file[0])
    window.show()
    window.activateWindow()
    qtbot.waitUntil(window.isActiveWindow)
    _with_key(window)
    field.open_button.click()

    assert window.focusWidget() is field.passphrase

    field.passphrase.setText("typed")
    reveal.unlock.button(GIVEN).click()
    _with_key(window)

    assert window.focusWidget() is field.passphrase

    button = field.locked_chip.button
    assert button is not None
    button.setFocus()
    button.click()

    assert field.path() is None
    assert field.passphrase.text() == ""
    assert window.focusWidget() is field.open_button


@pytest.mark.parametrize("is_research", [False, True])
def test_a_key_reveal_has_no_keyfile_and_no_plain_frame(
    window: MainWindow, is_research: bool
) -> None:
    reveal = window.reveal_page
    control = reveal.option_control

    if is_research:
        window.research_switch.click()

    assert "keyfile" in _token_ids(reveal)

    _with_key(window)
    shown = ["method", "cipher", "params", "save"] if is_research else ["auto", "save"]

    assert _token_ids(reveal) == shown
    assert not control.sheet.is_row_visible("keyfile")

    if not is_research:
        return

    model = reveal.cipher.model()
    assert isinstance(model, QStandardItemModel)
    item = model.item(reveal._ciphers.index(CipherId.NONE))
    entry = catalog.cipher(CipherId.NONE)

    assert control._notes["cipher"] == KEY_CIPHER_NOTE
    assert not item.isEnabled()
    assert item.text() == f"{entry.name} · {entry.tier} · {NOT_WITH_A_KEY}"
    assert item.text().endswith(" · not with a private key")

    reveal.unlock.button(GIVEN).click()

    assert item.isEnabled()
    assert item.text() == f"{entry.name} · {entry.tier}"
    assert "keyfile" in _token_ids(reveal)


def test_a_profiles_no_encryption_hides_the_cards(window: MainWindow) -> None:
    """A plain frame takes no key: with No encryption set while the key card is chosen, the
    cards hide and the password field shows, disabled, as for a password."""
    reveal = window.reveal_page
    window.research_switch.click()
    _with_key(window)
    reveal.cipher.setCurrentIndex(reveal._ciphers.index(CipherId.NONE))  # as a profile does
    reveal.cipher.activated.emit(reveal.cipher.currentIndex())

    assert not reveal.unlock.isVisibleTo(reveal)
    assert not reveal.private_key.isVisibleTo(reveal)
    assert reveal.password.isVisibleTo(reveal)
    assert not reveal.password.isEnabled()
    assert not reveal.takes_private_key(Path("me.cskey"))


def test_a_key_reveal_counts_no_password_parameters(window: MainWindow) -> None:
    reveal = window.reveal_page
    control = reveal.option_control
    window.research_switch.click()
    reveal.set_settings(Settings.of({"crypto.mem": 128 * 1024}))

    def parameters() -> Token:
        return next(token for token in control.line.tokens() if token.id == "params")

    assert parameters().label == "1 changed"

    _with_key(window)

    assert parameters().label == "Standard parameters"
    assert "crypto" not in {group.id for group in reveal.parameter_scope().groups}


def test_the_tokens_leave_out_the_keyfile_with_the_key(tmp_path: Path) -> None:
    key = RevealChoices(
        is_research=False, is_encrypted=True, has_keyfile=True, output_dir=tmp_path, uses_key=True
    )

    assert [token.id for token in reveal_tokens(key)] == ["auto", "save"]


@pytest.mark.filterwarnings("ignore:Function.*QDragEnterEvent:DeprecationWarning")
def test_a_cskey_dropped_on_its_zone_becomes_my_key(
    window: MainWindow, key_file: KeyFile, make_image: ImageFactory
) -> None:
    reveal = window.reveal_page
    overlay = window.drop_overlay
    path = key_file[0]
    window.show()

    def zone_shown(dragged: Path) -> bool:
        mime = QMimeData()
        mime.setUrls([QUrl.fromLocalFile(str(dragged))])
        event = QDragEnterEvent(
            QPoint(10, 10),
            Qt.DropAction.CopyAction,
            mime,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
        )
        window.dragEnterEvent(event)
        shown = not overlay._zones[DropZone.PRIVATE_KEY].isHidden()

        if not shown:
            window._hide_overlay()

        return shown

    assert not zone_shown(path)  # revealing with a password, as before

    _with_key(window)

    assert not zone_shown(make_image())

    window.mode.set_value("hide")

    assert not zone_shown(path)

    window.mode.set_value("reveal")

    assert zone_shown(path)

    position = overlay.mapTo(window, overlay._zones[DropZone.PRIVATE_KEY].geometry().center())
    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(str(path))])
    window.dropEvent(
        QDropEvent(
            QPointF(position),
            Qt.DropAction.CopyAction,
            mime,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
        )
    )

    assert reveal.private_key.path() == path
    assert not overlay.isVisible()


def test_revealing_with_a_key_never_writes_the_clipboard(
    window: MainWindow, key_file: KeyFile, make_image: ImageFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    reveal = window.reveal_page
    field = reveal.private_key
    path, key = key_file

    with clipboard_kept(monkeypatch):
        _with_key(window)
        field.set_file(make_image("photo.png"))
        field.set_file(path)
        field.passphrase.setText(STRONG)
        field.set_unlocked(key)
        field.unlocked_chip.clear_button.click()

    assert field.path() is None


def test_the_unlocked_chip_spells_its_fingerprint(qtbot: QtBot, key_file: KeyFile) -> None:
    field = PrivateKeyField()
    qtbot.addWidget(field)
    path, key = key_file
    field.set_file(path)
    field.set_unlocked(key)
    fingerprint = key.public_key().fingerprint

    assert field.unlocked_chip.fingerprint.accessibleName() == f"Fingerprint {spelled(fingerprint)}"
    assert field.unlocked_chip.clear_button.accessibleName() == "Clear private key"
    assert field.passphrase.accessibleName() == "Passphrase of the private key"
    assert not field.unlocked_chip.pq_tag.isVisibleTo(field)  # a classical key
