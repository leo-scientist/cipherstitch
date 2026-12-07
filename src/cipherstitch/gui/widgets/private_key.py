"""Your private key on the Reveal page: a chip to open your .cskey file, then its
passphrase, and once a reveal has unlocked it, a chip with its fingerprint. The unlocked key
stays in memory only, never on disk, until the page lets it go: the clear button, a switch to
the password or of Research mode, or the window closing (docs/security.md#what-the-app-keeps).
The passphrase never stays once the key is unlocked."""

from pathlib import Path

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QFrame, QHBoxLayout, QPushButton, QVBoxLayout, QWidget

from cipherstitch import service
from cipherstitch.errors import CipherStitchError, NotAvailableError
from cipherstitch.gui import theme
from cipherstitch.gui.file_dialogs import open_file_name
from cipherstitch.gui.messages import cant_read, sentence
from cipherstitch.gui.widgets.common import display_path, icon_label, label
from cipherstitch.gui.widgets.file_chip import FileChip
from cipherstitch.gui.widgets.password import PasswordEdit
from cipherstitch.gui.widgets.recipient import OWN_PQ_READY_TIP, KeyChip
from cipherstitch.gui.widgets.warning_list import WarningList

PRIVATE_KEY_SUFFIX = ".cskey"
NO_KEY = "No private key"
NO_KEY_NOTE = "Your .cskey file"
OPEN = "Open…"
OPEN_CAPTION = "Open your private key"
TITLE = "Private key"
PHRASE_FIELD = "Passphrase of the private key"
CLEAR = "Clear private key"
_ICON_SIZE = 22


class PrivateKeyField(QWidget):
    """Three states: no key file (the empty chip with *Open…*), a key file chosen and still
    locked (its chip, then the passphrase field), and the key unlocked (its chip with the
    fingerprint, no passphrase). Emits ``changed()`` when the file or the unlocked key
    changes. A file that can't be a private key leaves the field as it was, with the reason
    under it: an unlocked key cost a passphrase and a key derivation."""

    changed = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._path: Path | None = None
        self._key: service.PrivateKey | None = None
        self.open_button = QPushButton(OPEN)
        self.empty_chip = self._empty_chip()
        self.locked_chip = FileChip(remove_text=CLEAR, elides_meta=True)  # names a folder
        self.passphrase = PasswordEdit(PHRASE_FIELD, noun="passphrase")
        self.passphrase.setAccessibleName(PHRASE_FIELD)
        self.unlocked_chip = KeyChip(TITLE, CLEAR, pq_tip=OWN_PQ_READY_TIP, icon="lock-key-open")
        self.unlocked_chip.setProperty("unlocked", True)  # the accent border
        self.problem = WarningList(icon="x-circle", top_margin=0)  # names the file

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        for widget in (
            self.empty_chip,
            self.locked_chip,
            self.passphrase,
            self.unlocked_chip,
            self.problem,
        ):
            layout.addWidget(widget)

        self.open_button.clicked.connect(self._choose)
        self.locked_chip.remove_requested.connect(self.clear)
        self.unlocked_chip.clear_requested.connect(self.clear)
        self._show(None)

    def _empty_chip(self) -> QFrame:
        """The chip before a key file is chosen. Its buttons sit in ``empty_actions``."""
        chip = QFrame()
        chip.setObjectName("fileChip")
        text = QVBoxLayout()
        text.setSpacing(0)
        text.addWidget(label(NO_KEY))
        text.addWidget(label(NO_KEY_NOTE, "muted"))
        self.empty_actions = QHBoxLayout()
        self.empty_actions.setSpacing(8)
        self.empty_actions.addWidget(self.open_button)
        row = QHBoxLayout(chip)
        row.setContentsMargins(12, 8, 8, 8)
        row.setSpacing(12)
        row.addWidget(icon_label("keyhole", theme.ACCENT, _ICON_SIZE))
        row.addLayout(text, 1)
        row.addLayout(self.empty_actions)

        return chip

    def path(self) -> Path | None:
        """The key file chosen, locked or unlocked."""
        return self._path

    def fingerprint(self) -> str | None:
        """The unlocked key's fingerprint; none while locked, or for a PQ-ready key without
        ML-KEM (see :meth:`KeyChip.show_kind`)."""
        public = None if self._key is None else _public_key(self._key)

        return None if public is None else public.fingerprint

    def key(self) -> service.PrivateKey | None:
        """The key, once a reveal has unlocked it."""
        return self._key

    def set_file(self, path: Path) -> None:
        """Take the key file at ``path``, locked: any key unlocked before is forgotten. The
        service checks it can be a private key file, which costs no key derivation."""
        try:
            service.check_private_key(path)
        except OSError as exc:  # gone, or unreadable
            self._show(cant_read(path, exc))

            return
        except CipherStitchError as exc:  # names the file
            self._show(sentence(str(exc)))

            return

        self._path = path
        self._key = None
        self._forget_passphrase()
        self._show(None)
        self.changed.emit()

    def set_unlocked(self, key: service.PrivateKey) -> None:
        """``key``, unlocked from the chosen file: kept for the next reveals, and the
        passphrase is emptied."""
        self._key = key
        self._forget_passphrase()
        self._show(None)
        self.changed.emit()

    def lock(self) -> None:
        """Forget the unlocked key and the passphrase typed; the key file stays chosen."""
        had_key = self._key is not None
        self._key = None
        self._forget_passphrase()
        self._show(None)

        if had_key:
            self.changed.emit()

    def clear(self) -> None:
        """Forget the key file, the unlocked key and the passphrase."""
        had_focus = self._has_focus_in_chips()
        self._path = None
        self._key = None
        self._forget_passphrase()
        self._show(None)

        if had_focus:
            self.open_button.setFocus()  # the clear button it had is gone

        self.changed.emit()

    def show_wrong_passphrase(self, is_wrong: bool) -> None:
        """The passphrase's error border, after it didn't unlock the file."""
        if bool(self.passphrase.property("error")) != is_wrong:
            theme.set_property(self.passphrase, "error", is_wrong)

    def focus_passphrase(self) -> None:
        """The passphrase field, while the key file is still locked."""
        if self._path is not None and self._key is None:
            self.passphrase.setFocus()

    def _choose(self) -> None:
        chosen = open_file_name(self, OPEN_CAPTION, "", f"Private keys (*{PRIVATE_KEY_SUFFIX})")

        if chosen:
            self.set_file(Path(chosen))
            self.focus_passphrase()

    def _has_focus_in_chips(self) -> bool:
        buttons = (self.locked_chip.button, self.unlocked_chip.clear_button)

        return any(button is not None and button.hasFocus() for button in buttons)

    def _forget_passphrase(self) -> None:
        """setText drops the undo history, which clear() keeps for Cmd+Z."""
        self.passphrase.setText("")
        self.show_wrong_passphrase(False)

    def _show(self, problem: str | None) -> None:
        """The chip of the state, the passphrase while locked, and ``problem`` under them."""
        path, key = self._path, self._key
        self.empty_chip.setVisible(path is None)
        self.locked_chip.setVisible(path is not None and key is None)
        self.passphrase.setVisible(path is not None and key is None)
        self.unlocked_chip.setVisible(path is not None and key is not None)
        self.problem.set_messages(() if problem is None else (problem,))
        self.problem.setVisible(problem is not None)

        if path is None:
            return

        if key is None:
            meta = f"{path.name} · {display_path(path.parent)} · locked"
            self.locked_chip.set_file("keyhole", TITLE, meta)

            return

        public, source = _public_key(key), f"{path.name} · unlocked"

        if public is None:
            self.unlocked_chip.show_kind(key.kind, source)
        else:
            self.unlocked_chip.show_key(public, source)


def _public_key(key: service.PrivateKey) -> service.PublicKey | None:
    """``key``'s public key, none for a PQ-ready key on a build without ML-KEM: it still
    reveals classical frames there, so it unlocks and stays unlocked."""
    try:
        return key.public_key()
    except NotAvailableError:
        return None
