"""The recipient's public key on the Hide page: a field to paste its text, with *Open .cspub…*,
or once a key is in, a chip with its fingerprint and where it came from. Every change is
checked by the service as it happens, and a key taken leaves the field empty: its text never
stays there (docs/security.md#public-keys)."""

from pathlib import Path

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLineEdit, QPushButton, QVBoxLayout, QWidget

from cipherstitch import service
from cipherstitch.errors import CipherStitchError, DamagedPublicKeyError, InvalidPublicKeyError
from cipherstitch.gui import theme
from cipherstitch.gui.file_dialogs import open_file_name
from cipherstitch.gui.messages import cant_read, sentence
from cipherstitch.gui.widgets.common import ElidedLabel, icon_button, icon_label, label, tag
from cipherstitch.gui.widgets.warning_list import WarningList

PUBLIC_KEY_SUFFIX = ".cspub"
PLACEHOLDER = "Paste their public key"
FIELD_NAME = "Their public key"
OPEN = "Open .cspub…"
OPEN_CAPTION = "Open their public key"
HELP = "The key they sent you, starting with ciphst1, or their .cspub file."
NOT_A_KEY = "This isn't a CipherStitch public key. A public key starts with ciphst1 or ciphstpq1."
DAMAGED = "This key is damaged, its checksum doesn't match. Ask them to send it again."
TITLE = "Public key"
PQ_READY = "PQ-ready"
PQ_READY_TIP = (  # on their key, while hiding
    "This key also has a post-quantum part. Key exchange in Options decides whether a file uses it."
)
OWN_PQ_READY_TIP = "This key also has a post-quantum part. Senders in Research mode can use it."
CLEAR = "Clear public key"
NO_FINGERPRINT = "no fingerprint without ML-KEM"
ADVICE = "Only they can open it. Check the fingerprint with them, in person or by phone."
_ICON_SIZE = 22
_FINGERPRINT_ICON_SIZE = 13
_HEAD = 12  # the characters a pasted key's chip shows before the ellipsis: "ciphst1" and 5
_POST_QUANTUM_HEAD = 14  # "ciphstpq1" and 5
_TAIL = 6


def elided_key(key: service.PublicKey) -> str:
    """``key``'s text cut to its head and tail, ``ciphst1vwfe2…0dxh47``: a key's text never
    sets a width (about 2,000 characters for a post-quantum key), so it is cut in code."""
    text = key.text
    head = _POST_QUANTUM_HEAD if key.kind is service.KeyKind.POST_QUANTUM else _HEAD

    return f"{text[:head]}…{text[-_TAIL:]}"


def pasted_source(key: service.PublicKey) -> str:
    """Where a pasted key came from, as its chip says: ``pasted ciphst1vwfe2…0dxh47``."""
    return f"pasted {elided_key(key)}"


def spelled(fingerprint: str) -> str:
    """``fingerprint`` for a screen reader, a pause between groups: ``4F2A, 9C1B, …``."""
    return ", ".join(fingerprint.split())


class KeyChip(QFrame):
    """A key in a chip: an icon (their public key's identification card, or an unlocked
    private key's open lock), the title with the PQ-ready tag for a key with a post-quantum
    part (``pq_tip`` its tooltip), the key's fingerprint and where it came from, and a clear
    button (``clear_requested``)."""

    clear_requested = Signal()

    def __init__(
        self,
        title: str,
        clear_text: str,
        parent: QWidget | None = None,
        *,
        pq_tip: str,
        icon: str = "identification-card",
    ) -> None:
        super().__init__(parent)
        self.setObjectName("fileChip")
        self.title = label(title)
        self.pq_tag = tag(PQ_READY, "outline")
        self.pq_tag.setToolTip(pq_tip)
        self.fingerprint = label(role="fingerprint")
        self.source = ElidedLabel("muted")  # a file's name, cut rather than widen the form
        self.clear_button = icon_button("x", self.clear_requested.emit, clear_text)
        self.clear_button.setObjectName("chipRemove")

        heading = QHBoxLayout()
        heading.setSpacing(8)
        heading.addWidget(self.title)
        heading.addWidget(self.pq_tag)
        heading.addStretch(1)
        meta = QHBoxLayout()
        meta.setSpacing(6)
        meta.addWidget(icon_label("fingerprint-simple", theme.ACCENT_300, _FINGERPRINT_ICON_SIZE))
        meta.addWidget(self.fingerprint)
        meta.addWidget(self.source, 1)
        text = QVBoxLayout()
        text.setSpacing(3)
        text.addLayout(heading)
        text.addLayout(meta)
        row = QHBoxLayout(self)
        row.setContentsMargins(12, 8, 8, 8)
        row.setSpacing(12)
        row.addWidget(icon_label(icon, theme.ACCENT, _ICON_SIZE))
        row.addLayout(text, 1)
        row.addWidget(self.clear_button)

    def show_key(self, key: service.PublicKey, source: str) -> None:
        self.pq_tag.setVisible(key.kind is service.KeyKind.POST_QUANTUM)
        self.fingerprint.setText(key.fingerprint)
        self.fingerprint.setAccessibleName(f"Fingerprint {spelled(key.fingerprint)}")
        self.source.setText(f"· {source}")

    def show_kind(self, kind: service.KeyKind, source: str) -> None:
        """A key whose fingerprint this build can't work out: a PQ-ready private key without
        ML-KEM, whose public key, which the fingerprint covers, needs it."""
        self.pq_tag.setVisible(kind is service.KeyKind.POST_QUANTUM)
        self.fingerprint.setText(NO_FINGERPRINT)
        self.fingerprint.setAccessibleName(NO_FINGERPRINT)
        self.source.setText(f"· {source}")


class RecipientField(QWidget):
    """Emits ``changed()`` when a key is taken or cleared. Text that isn't a key stays in the
    field with the reason under it; a file that isn't one leaves the field as it was."""

    changed = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._key: service.PublicKey | None = None
        self.edit = QLineEdit(placeholderText=PLACEHOLDER)
        self.edit.setAccessibleName(FIELD_NAME)
        self.open_button = QPushButton(theme.icon("folder-open"), OPEN)
        self.help = WarningList(icon="info", color=theme.MUTED, role="muted", top_margin=0)
        self.help.set_messages([HELP])
        self.problem = WarningList(icon="x-circle", top_margin=0)  # may name a file
        self.chip = KeyChip(TITLE, CLEAR, pq_tip=PQ_READY_TIP)
        self.advice = WarningList(icon="info", color=theme.MUTED, role="muted", top_margin=0)
        self.advice.set_messages([ADVICE])

        self._paste_row = QWidget()
        paste = QHBoxLayout(self._paste_row)
        paste.setContentsMargins(0, 0, 0, 0)
        paste.setSpacing(8)
        paste.addWidget(self.edit, 1)
        paste.addWidget(self.open_button)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        for widget in (self._paste_row, self.help, self.problem, self.chip, self.advice):
            layout.addWidget(widget)

        self.edit.textChanged.connect(self._on_text)
        self.open_button.clicked.connect(self._choose)
        self.chip.clear_requested.connect(self.clear)
        self._show_problem(None)

    def key(self) -> service.PublicKey | None:
        return self._key

    def set_file(self, path: Path) -> None:
        """Take the key in the .cspub file at ``path``. One that can't be read replaces a key
        already in, so that the reason shows."""
        try:
            key = service.read_public_key(path)
        except OSError as exc:  # gone, or unreadable
            problem = cant_read(path, exc)
        except CipherStitchError as exc:  # names the file
            problem = sentence(str(exc))
        else:
            self._take(key, path.name)

            return

        had_key = self._key is not None
        self._key = None
        self._show_problem(problem)

        if had_key:
            self.changed.emit()

    def clear(self) -> None:
        """Forget the key: the field is empty again, for another."""
        had_focus = self.chip.clear_button.hasFocus()
        self._key = None
        self._show_problem(None)

        if had_focus:
            self.edit.setFocus()

        self.changed.emit()

    def _on_text(self, text: str) -> None:
        if self._key is not None:
            return  # emptied as the key was taken

        if not text.strip():
            self._show_problem(None)

            return

        try:
            key = service.read_public_key(text)  # whitespace and line breaks are dropped
        except DamagedPublicKeyError:
            self._show_problem(DAMAGED)
        except InvalidPublicKeyError:
            self._show_problem(NOT_A_KEY)
        except CipherStitchError as exc:  # a key of a newer version
            self._show_problem(sentence(str(exc)))
        else:
            self._take(key, pasted_source(key))

    def _choose(self) -> None:
        chosen = open_file_name(self, OPEN_CAPTION, "", f"Public keys (*{PUBLIC_KEY_SUFFIX})")

        if chosen:
            self.set_file(Path(chosen))

    def _take(self, key: service.PublicKey, source: str) -> None:
        had_focus = self.edit.hasFocus() or self.open_button.hasFocus()
        self._key = key
        # The key text never stays in the field, nor in its undo history: clear() would keep
        # it for Cmd+Z, setText drops the history.
        self.edit.setText("")
        self.chip.show_key(key, source)
        self._show_problem(None)

        if had_focus:
            self.chip.clear_button.setFocus()  # the field it had is gone

        self.changed.emit()

    def _show_problem(self, problem: str | None) -> None:
        """The field with the help line, or ``problem``, or the chip of the key taken."""
        has_key = self._key is not None
        self.problem.set_messages(() if problem is None else (problem,))
        self._paste_row.setVisible(not has_key)
        self.help.setVisible(not has_key and problem is None)
        self.problem.setVisible(not has_key and problem is not None)
        self.chip.setVisible(has_key)
        self.advice.setVisible(has_key)

        if bool(self.edit.property("error")) != (problem is not None):
            theme.set_property(self.edit, "error", problem is not None)
