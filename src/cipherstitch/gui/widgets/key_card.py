"""Your public key, as the Keys sheet shows it once a key pair is made or a private key is
unlocked: the fingerprint large, to read to the people who send you files, the key's text cut
to its head and tail, *Copy* and *Save .cspub…*. *Copy* is the app's only clipboard write: a
public key is no secret. Saving never replaces a file."""

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QFrame, QHBoxLayout, QPushButton, QVBoxLayout, QWidget

from cipherstitch import service
from cipherstitch.errors import CipherStitchError
from cipherstitch.gui import theme
from cipherstitch.gui.file_dialogs import save_file_name
from cipherstitch.gui.messages import cant_save, sentence
from cipherstitch.gui.widgets.common import display_path, free_path, icon_label, label, tag
from cipherstitch.gui.widgets.recipient import (
    OWN_PQ_READY_TIP,
    PQ_READY,
    PUBLIC_KEY_SUFFIX,
    elided_key,
    spelled,
)
from cipherstitch.gui.widgets.warning_list import WarningList

YOUR_KEY = "Your public key"
SAFE_TO_SHARE = "safe to share"
READ_IT = (
    "Senders see this fingerprint. Read it to them by phone or in person, so they know the "
    "key is yours."
)
COPY = "Copy"
COPIED = "Copied"
SAVE = "Save .cspub…"
SAVED = "Saved"
SAVE_CAPTION = "Save your public key"
EXISTS = (
    "{file} already exists in {folder}. CipherStitch never replaces a file, so choose another name."
)
_TITLE_ICON_SIZE = 18
_FINGERPRINT_ICON_SIZE = 16


def chosen_path(chosen: str, suffix: str) -> Path:
    """The path a save dialog gave, ending in ``suffix``: a name typed without it gets it."""
    path = Path(chosen)

    return path if path.suffix.lower() == suffix else path.with_name(path.name + suffix)


def already_exists(path: Path) -> str:
    """Why a key isn't saved to ``path``: the dialog may have asked to replace the file, but
    CipherStitch never does."""
    return EXISTS.format(file=path.name, folder=display_path(path.parent))


def save_problem(path: Path, error: Exception) -> str:
    """Why a key couldn't be saved to ``path``: there already (a file made since it was
    chosen), or the system's reason."""
    if isinstance(error, FileExistsError) or isinstance(error.__cause__, FileExistsError):
        return already_exists(path)

    if isinstance(error, OSError):
        return cant_save(path, error)

    return sentence(str(error))


class PublicKeyCard(QFrame):
    """``show_key`` fills it with a public key, which it keeps for *Copy* and *Save .cspub…*
    until ``clear``."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("keyCard")
        self._key: service.PublicKey | None = None
        self._suggested = Path()
        self.pq_tag = tag(PQ_READY, "outline")
        self.pq_tag.setToolTip(OWN_PQ_READY_TIP)
        self.fingerprint = label(role="fingerprintLarge")
        self.fingerprint.setTextFormat(Qt.TextFormat.PlainText)
        self.key_text = label()  # cut to its head and tail: a key's text never sets a width
        self.key_text.setObjectName("keyText")
        self.key_text.setTextFormat(Qt.TextFormat.PlainText)
        self.copy_button = QPushButton()
        self.copy_button.clicked.connect(self._copy)
        self.save_button = QPushButton()
        self.save_button.clicked.connect(self._save)
        self.problem = WarningList(icon="x-circle", top_margin=0)  # names the file

        heading = QHBoxLayout()
        heading.setSpacing(8)
        heading.addWidget(icon_label("identification-card", theme.ACCENT, _TITLE_ICON_SIZE))
        heading.addWidget(label(YOUR_KEY))
        heading.addWidget(self.pq_tag)
        heading.addStretch(1)
        heading.addWidget(label(SAFE_TO_SHARE, "muted"))
        fingerprint = QHBoxLayout()
        fingerprint.setSpacing(10)
        icon = icon_label("fingerprint-simple", theme.ACCENT_300, _FINGERPRINT_ICON_SIZE)
        fingerprint.addWidget(icon)
        fingerprint.addWidget(self.fingerprint, 1)
        actions = QHBoxLayout()
        actions.setSpacing(8)
        actions.addWidget(self.key_text, 1)
        actions.addWidget(self.copy_button)
        actions.addWidget(self.save_button)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(12)
        layout.addLayout(heading)
        layout.addLayout(fingerprint)
        layout.addWidget(label(READ_IT, "muted", wrap=True))
        layout.addLayout(actions)
        layout.addWidget(self.problem)
        self.clear()

    def key(self) -> service.PublicKey | None:
        return self._key

    def show_key(self, key: service.PublicKey, key_file: Path) -> None:
        """``key``, the public key of the private key file ``key_file``, whose name saving
        suggests with .cspub, in its folder."""
        self._key = key
        self._suggested = free_path(key_file.parent, key_file.stem, PUBLIC_KEY_SUFFIX)
        self.pq_tag.setVisible(key.kind is service.KeyKind.POST_QUANTUM)
        self.fingerprint.setText(key.fingerprint)
        self.fingerprint.setAccessibleName(f"Fingerprint {spelled(key.fingerprint)}")
        self.key_text.setText(elided_key(key))
        self.key_text.setAccessibleName(YOUR_KEY)
        self._show_done(self.copy_button, "copy", COPY)
        self._show_done(self.save_button, "floppy-disk", SAVE)
        self._show_problem(None)

    def clear(self) -> None:
        """Forget the key: the sheet has closed."""
        self._key = None
        self.pq_tag.hide()
        self.fingerprint.clear()
        self.key_text.clear()
        self._show_done(self.copy_button, "copy", COPY)
        self._show_done(self.save_button, "floppy-disk", SAVE)
        self._show_problem(None)

    def _copy(self) -> None:
        """The key's whole text, the one thing the app ever puts on the clipboard."""
        if self._key is None:
            return

        QGuiApplication.clipboard().setText(self._key.text)
        self._show_done(self.copy_button, "check", COPIED)

    def _save(self) -> None:
        """A .cspub file where the user chooses. The service never replaces a file already
        there, which the dialog may have offered to replace."""
        key = self._key

        if key is None:
            return

        filters = f"Public keys (*{PUBLIC_KEY_SUFFIX})"
        chosen, _ = save_file_name(self, SAVE_CAPTION, str(self._suggested), filters, filters)

        if not chosen:
            return

        path = chosen_path(chosen, PUBLIC_KEY_SUFFIX)

        try:
            service.save_public_key(path, key)
        except (CipherStitchError, OSError) as exc:
            self._show_problem(save_problem(path, exc))

            return

        self._suggested = free_path(path.parent, path.stem, PUBLIC_KEY_SUFFIX)  # another copy
        self._show_done(self.save_button, "check", SAVED)
        self._show_problem(None)

    def _show_done(self, button: QPushButton, icon: str, text: str) -> None:
        button.setIcon(theme.icon(icon))
        button.setText(text)

    def _show_problem(self, problem: str | None) -> None:
        self.problem.set_messages(() if problem is None else (problem,))
        self.problem.setVisible(problem is not None)
