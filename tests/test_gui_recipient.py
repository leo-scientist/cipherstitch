"""Hiding for one person's public key on the Hide page: the choice in *Who can open it*, the
recipient field and its chip, the Options that follow it, the drop zone for a .cspub file,
and a whole hide on the worker."""

from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6")

from PySide6.QtCore import QMimeData, QPoint, QPointF, Qt, QUrl
from PySide6.QtGui import QDragEnterEvent, QDropEvent
from PySide6.QtWidgets import QLabel, QLineEdit, QPlainTextEdit, QWidget
from pytestqt.qtbot import QtBot

from cipherstitch import service
from cipherstitch.catalog import CipherId
from cipherstitch.gui import file_dialogs
from cipherstitch.gui.main_window import MainWindow
from cipherstitch.gui.pages import hide_secret
from cipherstitch.gui.pages.hide_options import CLASSICAL_KEY, NO_KEY_YET
from cipherstitch.gui.widgets import keyfile as keyfile_widget
from cipherstitch.gui.widgets.drop_overlay import DropZone
from cipherstitch.gui.widgets.options import Token
from cipherstitch.gui.widgets.recipient import (
    DAMAGED,
    HELP,
    NOT_A_KEY,
    KeyChip,
    pasted_source,
    spelled,
)
from cipherstitch.params.settings import Settings
from cipherstitch.recipients import keys

from .conftest import ImageFactory
from .gui_support import STRONG, clipboard_kept, isolated_session, new_window
from .test_recipient_keys import key_text

KEY_TOKENS = ["method", "cipher", "kex", "save"]


@pytest.fixture(autouse=True)
def session(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    isolated_session(monkeypatch, tmp_path)


@pytest.fixture
def window(qtbot: QtBot, tmp_path: Path) -> MainWindow:
    return new_window(qtbot, tmp_path)


@pytest.fixture
def private_key() -> keys.PrivateKey:
    return keys.new_private_key()


def _for_key(window: MainWindow) -> None:
    window.hide_page.lock.button(hide_secret.ONE_PERSON).click()


def _tokens(window: MainWindow) -> list[str]:
    return [token.id for token in window.hide_page.option_control.line.tokens()]


def _texts(widget: QWidget) -> list[str]:
    """Every text the window shows or reads out: fields, labels, tooltips, names."""
    texts: list[str] = []

    for child in widget.findChildren(QWidget):
        texts += [child.toolTip(), child.accessibleName(), child.accessibleDescription()]

        if isinstance(child, QLineEdit | QLabel):
            texts.append(child.text())
        elif isinstance(child, QPlainTextEdit):
            texts.append(child.toPlainText())

    return texts


def _open_dialog_chooses(monkeypatch: pytest.MonkeyPatch, path: Path) -> list[tuple[str, ...]]:
    """Every open dialog picks ``path``, through ``file_dialogs``; what each was asked."""
    asked: list[tuple[str, ...]] = []

    def open_file(_parent: QWidget, *args: str) -> tuple[str, str]:
        asked.append(args)

        return str(path), ""

    monkeypatch.setattr(file_dialogs, "QFileDialog", SimpleNamespace(getOpenFileName=open_file))

    return asked


def _drag(window: MainWindow, path: Path) -> None:
    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(str(path))])
    event = QDragEnterEvent(
        QPoint(10, 10),
        Qt.DropAction.CopyAction,
        mime,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    window.dragEnterEvent(event)


def _drop_on(window: MainWindow, zone: DropZone, path: Path) -> None:
    overlay = window.drop_overlay
    position = overlay.mapTo(window, overlay._zones[zone].geometry().center())
    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(str(path))])
    event = QDropEvent(
        QPointF(position),
        Qt.DropAction.CopyAction,
        mime,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    window.dropEvent(event)


def _post_quantum(key: keys.PublicKey) -> keys.PublicKey:
    """A stand-in for a key with a post-quantum part, which phase 8 adds: its kind only."""
    stand_in = object.__new__(keys.PublicKey)
    object.__setattr__(stand_in, "kind", keys.Kind.POST_QUANTUM)
    object.__setattr__(stand_in, "key", key.key)

    return stand_in


def test_the_cards_choose_the_side_and_both_inputs_stay(
    window: MainWindow,
    private_key: keys.PrivateKey,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hide = window.hide_page
    key = private_key.public_key()
    keyfile = tmp_path / "second.key"
    service.new_keyfile(keyfile)
    monkeypatch.setattr(keyfile_widget, "open_file_name", lambda *_args: str(keyfile))
    hide.keyfile.chip.change_requested.emit()
    hide.password.line_edit.setText(STRONG)
    hide.password.repeat_edit.setText(STRONG)

    assert hide.lock.value() == hide_secret.ANYONE
    assert hide.password.isVisibleTo(hide)
    assert not hide.recipient.isVisibleTo(hide)
    assert (hide.options().password, hide.options().keyfile) == (STRONG, keyfile)

    _for_key(window)

    assert not hide.password.isVisibleTo(hide)
    assert hide.recipient.isVisibleTo(hide)
    assert hide.recipient.help.messages() == (HELP,)
    assert hide.footer.status_text.text() == "Choose what to hide"

    hide.recipient.edit.setText(key.text)
    options = hide.options()

    assert (options.password, options.keyfile, options.recipient) == (None, None, key)

    hide.lock.button(hide_secret.ANYONE).click()

    assert hide.password.text() == STRONG  # kept while the other side showed
    assert (hide.options().recipient, hide.options().keyfile) == (None, keyfile)

    _for_key(window)

    assert hide.recipient.key() == key
    assert hide.recipient.chip.isVisibleTo(hide)


def test_the_focus_follows_the_field_and_the_chip(
    qtbot: QtBot, window: MainWindow, private_key: keys.PrivateKey
) -> None:
    """A click on *One person* focuses the paste field; the chip's clear button takes the
    focus from the field it replaces, and gives it back."""
    field = window.hide_page.recipient
    window.show()
    window.activateWindow()
    qtbot.waitUntil(window.isActiveWindow)
    _for_key(window)

    assert window.focusWidget() is field.edit

    field.edit.insert(private_key.public_key().text)

    assert window.focusWidget() is field.chip.clear_button

    field.chip.clear_button.click()

    assert window.focusWidget() is field.edit


def test_a_pasted_key_becomes_the_chip_and_its_text_goes(
    window: MainWindow, private_key: keys.PrivateKey
) -> None:
    hide = window.hide_page
    key = private_key.public_key()
    text = key.text
    _for_key(window)
    hide.recipient.edit.insert(f"  {text[:20].upper()}\n{text[20:50]} \r\n{text[50:]}\n")

    assert hide.recipient.key() == key
    assert hide.recipient.edit.text() == ""
    assert not hide.recipient.edit.isUndoAvailable()  # Cmd+Z can't bring it back
    assert not hide.recipient.edit.isVisibleTo(hide)
    assert hide.recipient.chip.isVisibleTo(hide)
    assert hide.recipient.advice.isVisibleTo(hide)
    assert hide.recipient.chip.fingerprint.text() == key.fingerprint
    assert hide.recipient.chip.source.text() == f"· {pasted_source(key)}"
    assert not hide.recipient.chip.pq_tag.isVisibleTo(hide)
    assert not any(text in shown for shown in _texts(window))
    assert not any(text in shown for shown in _texts(hide.option_control.sheet))

    hide.recipient.chip.clear_button.click()

    assert hide.recipient.key() is None
    assert hide.recipient.edit.isVisibleTo(hide)
    assert hide.recipient.help.isVisibleTo(hide)
    assert not hide.recipient.edit.isUndoAvailable()

    hide.recipient.edit.undo()

    assert hide.recipient.edit.text() == ""
    assert hide.recipient.key() is None


def test_text_that_isnt_a_key_says_why_under_the_field(
    window: MainWindow, private_key: keys.PrivateKey
) -> None:
    hide = window.hide_page
    field = hide.recipient
    text = private_key.public_key().text
    _for_key(window)
    field.edit.setText("Hi Kit, my key is attached")

    assert field.problem.messages() == (NOT_A_KEY,)
    assert field.problem.isVisibleTo(hide)
    assert not field.help.isVisibleTo(hide)
    assert field.edit.property("error") is True
    assert field.edit.text() == "Hi Kit, my key is attached"  # stays, to be fixed
    assert hide.footer.status_text.text() == "Choose what to hide"

    damaged = text[:-3] + ("p" if text[-3] == "q" else "q") + text[-2:]
    field.edit.setText(damaged)

    assert field.problem.messages() == (DAMAGED,)
    assert field.key() is None

    field.edit.setText(key_text(private_key.public_key().key, version=2))

    assert field.problem.messages() == (f"{keys.NEWER_PUBLIC_KEY}.",)

    field.edit.setText(" \n ")

    assert field.help.isVisibleTo(hide)
    assert not field.problem.isVisibleTo(hide)
    assert field.edit.property("error") is False


def test_a_cspub_opens_through_the_dialogs_and_names_the_file(
    window: MainWindow,
    private_key: keys.PrivateKey,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hide = window.hide_page
    field = hide.recipient
    key = private_key.public_key()
    path = tmp_path / "anna.cspub"
    service.save_public_key(path, key)
    asked = _open_dialog_chooses(monkeypatch, path)
    _for_key(window)
    field.open_button.click()

    assert asked == [("Open their public key", "", "Public keys (*.cspub)")]
    assert field.key() == key
    assert field.chip.source.text() == "· anna.cspub"

    note = tmp_path / "note.cspub"
    note.write_text("Hi Kit", encoding="utf-8")
    hide.set_public_key_file(note)  # one that isn't a key replaces it, and says why

    assert field.key() is None
    assert field.problem.messages() == ("note.cspub isn't a CipherStitch public key.",)

    hide.set_public_key_file(tmp_path / "gone.cspub")

    assert field.problem.messages() == ("Can't read gone.cspub: No such file or directory.",)


def test_the_chip_says_the_fingerprint_and_where_the_key_came_from(
    qtbot: QtBot, private_key: keys.PrivateKey
) -> None:
    key = private_key.public_key()
    chip = KeyChip("Public key", "Clear public key")
    qtbot.addWidget(chip)
    chip.show_key(key, pasted_source(key))
    chip.show()

    assert pasted_source(key) == f"pasted {key.text[:12]}…{key.text[-6:]}"
    assert chip.fingerprint.property("role") == "fingerprint"
    assert chip.fingerprint.accessibleName() == f"Fingerprint {spelled(key.fingerprint)}"
    assert spelled("4F2A 9C1B 77D0 1E4C 88AB") == "4F2A, 9C1B, 77D0, 1E4C, 88AB"
    assert not chip.pq_tag.isVisible()

    post_quantum = _post_quantum(key)
    chip.show_key(post_quantum, pasted_source(post_quantum))

    assert pasted_source(post_quantum) == (
        f"pasted {post_quantum.text[:14]}…{post_quantum.text[-6:]}"
    )
    assert post_quantum.text.startswith("ciphstpq1")
    assert chip.pq_tag.isVisible()
    assert chip.pq_tag.text() == "PQ-ready"
    assert chip.pq_tag.toolTip().startswith("This key also has a post-quantum part.")


@pytest.mark.parametrize("is_research", [False, True])
def test_key_exchange_replaces_the_keyfile_and_no_encryption_is_off(
    qtbot: QtBot, window: MainWindow, private_key: keys.PrivateKey, is_research: bool
) -> None:
    hide = window.hide_page
    control = hide.option_control

    if is_research:
        window.research_switch.click()

    assert "keyfile" in _tokens(window)

    _for_key(window)
    labels = {token.id: token.label for token in control.line.tokens()}

    assert _tokens(window)[:3] == KEY_TOKENS[:3]
    assert labels["kex"] == "Classical key exchange"
    assert "keyfile" not in labels
    assert control._notes["cipher"].startswith("With a public key the payload is always")
    assert control.sheet.is_row_visible("kex")
    assert not control.sheet.is_row_visible("keyfile")
    assert hide._secret.key_exchange_note.text() == NO_KEY_YET

    window.show()
    control.line.button("kex").click()

    assert control.popover.isVisible()
    assert control.popover.row() is hide._secret.key_exchange
    assert control.popover.title.text() == "Key exchange"

    hide.recipient.edit.setText(private_key.public_key().text)

    assert hide._secret.key_exchange_note.text() == CLASSICAL_KEY

    control.close_popover()
    popover = hide.cipher.popover
    rows = {option.id: index for index, option in enumerate(popover._options)}

    if is_research:
        item = popover.list.item(rows[CipherId.NONE])
        caption = popover._rows[rows[CipherId.NONE]]._caption

        assert not item.flags() & Qt.ItemFlag.ItemIsEnabled
        assert caption.text() == hide_secret.NOT_WITH_A_KEY
        assert item.toolTip() == hide_secret.ALWAYS_ENCRYPTS

        hide.lock.button(hide_secret.ANYONE).click()

        assert popover.list.item(rows[CipherId.NONE]).flags() & Qt.ItemFlag.ItemIsEnabled
        assert caption.text() != hide_secret.NOT_WITH_A_KEY
    else:
        assert CipherId.NONE not in rows  # Standard always encrypts


def test_a_key_hide_counts_no_password_parameters(window: MainWindow) -> None:
    """No key is derived from a password, so changed crypto parameters don't flag the
    Parameters token, and the editor doesn't list them."""
    hide = window.hide_page
    control = hide.option_control
    window.research_switch.click()
    hide.set_settings(Settings.of({"crypto.mem": 128 * 1024}))

    def parameters() -> Token:
        return next(token for token in control.line.tokens() if token.id == "params")

    assert (parameters().label, parameters().is_warning) == ("1 changed", True)

    _for_key(window)

    assert (parameters().label, parameters().is_warning) == ("Standard parameters", False)
    assert "crypto" not in {group.id for group in hide.parameter_scope().groups}

    hide.lock.button(hide_secret.ANYONE).click()

    assert (parameters().label, parameters().is_warning) == ("1 changed", True)


def test_interim_the_app_hides_classically_for_a_pq_ready_key(window: MainWindow) -> None:
    """Until phase 8c's Key exchange row offers hybrid post-quantum, the app asks for the
    classical key exchange its token shows, also in Research mode, and makes no choice while
    no key is in. 8c replaces this test with the row's own."""
    hide = window.hide_page
    window.research_switch.click()
    _for_key(window)

    assert hide.options().post_quantum is None

    pq_ready = keys.PrivateKey(keys.Kind.POST_QUANTUM, bytes(range(32))).public_key()
    hide.recipient.edit.setText(pq_ready.text)
    options = hide.options()

    assert options.recipient == pq_ready
    assert options.post_quantum is False
    assert options.key_exchange is service.KeyExchange.CLASSICAL


def test_no_encryption_hides_the_cards(window: MainWindow) -> None:
    """Without a cipher nothing is locked: the warning line, whichever card was chosen."""
    hide = window.hide_page
    window.research_switch.click()
    _for_key(window)
    hide.cipher.set_cipher(CipherId.NONE)

    assert not hide.lock.isVisibleTo(hide)
    assert not hide.recipient.isVisibleTo(hide)
    assert hide.no_encryption_warning.isVisibleTo(hide)
    assert hide.options().recipient is None
    assert "kex" not in _tokens(window)


def test_a_whole_hide_for_a_public_key(
    qtbot: QtBot,
    window: MainWindow,
    make_image: ImageFactory,
    secret_file: Path,
    private_key: keys.PrivateKey,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hide = window.hide_page
    key = private_key.public_key()
    steps: list[str] = []
    monkeypatch.setattr(hide.footer, "show_step", lambda _i, _n, text: steps.append(text))
    hide.set_payload_file(secret_file)
    hide.set_carrier_file(make_image(size=(320, 240)))
    with_password = hide.capacity.used.text()
    _for_key(window)

    assert hide.capacity.used.text() != with_password  # 16 bytes more
    assert hide.footer.status_text.text() == "Add their public key"
    assert not hide.footer.primary.isEnabled()
    assert not hide.secret_step.is_done()

    before_the_key = hide.capacity.used.text()  # the recipient frame counts already
    hide.recipient.edit.setText(key.text)

    assert hide.capacity.used.text() == before_the_key
    assert hide.secret_step.is_done()
    assert hide.footer.status_text.text() == "Ready"

    hide.footer.primary.click()
    qtbot.waitUntil(lambda: not hide.footer.is_working, timeout=20000)
    short = service.short_fingerprint(key)

    assert hide.footer.status_text.text() == f"Hidden for {short} · embedded.png"
    assert steps[0] == f"Encrypting for {short} · AES-256-GCM"

    out = tmp_path / "out"
    result = service.reveal(tmp_path / "embedded.png", out, private_key=private_key)

    assert result.path.read_bytes() == secret_file.read_bytes()


@pytest.mark.filterwarnings("ignore:Function.*QDragEnterEvent:DeprecationWarning")
def test_a_cspub_dropped_on_its_zone_becomes_their_key(
    window: MainWindow, private_key: keys.PrivateKey, make_image: ImageFactory, tmp_path: Path
) -> None:
    hide = window.hide_page
    overlay = window.drop_overlay
    key = private_key.public_key()
    path = tmp_path / "anna.cspub"
    service.save_public_key(path, key)
    window.show()

    def zone_shown(dragged: Path) -> bool:
        _drag(window, dragged)
        shown = not overlay._zones[DropZone.PUBLIC_KEY].isHidden()
        window._hide_overlay()

        return shown

    assert not zone_shown(path)  # hiding with a password, as before

    _for_key(window)

    assert zone_shown(path)
    assert not zone_shown(make_image())

    window.mode.set_value("reveal")

    assert not zone_shown(path)

    window.mode.set_value("hide")
    _drag(window, path)
    _drop_on(window, DropZone.PUBLIC_KEY, path)

    assert hide.recipient.key() == key
    assert not overlay.isVisible()


def test_hiding_for_a_key_never_writes_the_clipboard(
    window: MainWindow,
    private_key: keys.PrivateKey,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hide = window.hide_page
    key = private_key.public_key()
    path = tmp_path / "anna.cspub"
    service.save_public_key(path, key)

    with clipboard_kept(monkeypatch):
        _for_key(window)
        hide.recipient.edit.insert(key.text)
        hide.recipient.chip.clear_button.click()
        hide.recipient.edit.setText("Hi Kit, my key is attached")
        hide.set_public_key_file(path)

    assert hide.recipient.key() == key


def test_the_clipboard_guard_sees_the_copies_qt_makes(
    qtbot: QtBot, monkeypatch: pytest.MonkeyPatch
) -> None:
    edit = QLineEdit("ciphst1")
    qtbot.addWidget(edit)
    edit.selectAll()

    with pytest.raises(AssertionError), clipboard_kept(monkeypatch):
        edit.copy()  # in C++: the patched Python setters never see it
