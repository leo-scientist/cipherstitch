"""The Keys sheet over the window: a new key pair, or the public key got back from your private
key, then your public key's card. The header's Keys menu opens it, and so does *Make a key
pair…* in the Reveal page's private key field. Its controller (pages/keys_control.py) asks
where to save and derives the keys on the worker; the sheet shows the forms, the busy state
and the result. In Research mode the new key pair's form asks for its kind: classical, or
PQ-ready with a post-quantum part as well (public-key plan D5).

Nothing stays: a passphrase is emptied once used and when the sheet closes, and the key file
chosen and the public key shown are forgotten on closing (docs/security.md#what-the-app-keeps).
"""

from enum import StrEnum
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QPushButton, QVBoxLayout, QWidget

from cipherstitch import service
from cipherstitch.gui import theme
from cipherstitch.gui.messages import sentence
from cipherstitch.gui.widgets.common import (
    SHOW_IN_FOLDER,
    ElidedLabel,
    column,
    display_path,
    icon_label,
    label,
    plain_tooltip,
)
from cipherstitch.gui.widgets.key_card import PublicKeyCard
from cipherstitch.gui.widgets.password import PasswordField
from cipherstitch.gui.widgets.private_key import PrivateKeyField
from cipherstitch.gui.widgets.segmented import SegmentedControl
from cipherstitch.gui.widgets.sheet import Sheet
from cipherstitch.gui.widgets.warning_list import WarningList

NEW_PAIR = "New key pair"
PAIR_CREATED = "Key pair created"
GET_BACK = "Get a public key back"
NEW_INTRO = (
    "Give the public key to people who send you files. Keep the private key and its "
    "passphrase to yourself."
)
KIND_LABEL = "Kind"
CLASSICAL = "classical"  # the Kind segments
PQ_READY = "pq"
KINDS = ((CLASSICAL, "Classical", ""), (PQ_READY, "PQ-ready", "atom"))
EXPERIMENTAL = "Experimental"
KIND_NOTES = {
    # A classical key's text is 74 characters (docs/format.md#recipient-keys)
    CLASSICAL: "Short, about 75 characters. Works for every sender.",
    PQ_READY: (
        "Adds a post-quantum part. Anyone can still send to it classically. Senders in "
        "Research can also use the post-quantum part. About 2,000 characters."
    ),
}
PHRASE_LABEL = "Passphrase for the private key"
NO_RECOVERY = "Nobody can recover it. Next you choose where to save the private key."
BACK_INTRO = "Lost your .cspub file? Unlock your private key to get its public key back."
CANCEL = "Cancel"
CREATE = "Create…"
CREATING = "Creating…"
UNLOCK = "Unlock"
UNLOCKING = "Unlocking…"
SAVED_TO = "Private key saved to {path}"
LOSS_WARNING = "Lose {file} or its passphrase, and nobody can open the files sent to you."
_NEW_ICON = "plus-circle"
_BACK_ICON = "identification-card"
_SAVED_ICON_SIZE = 18
_BODY_SPACING = 18
_FORM_SPACING = 8
_KIND_SPACING = 6


class Form(StrEnum):
    NEW = "new"  # a new key pair
    BACK = "back"  # a public key got back from a private key


class KeySheet(Sheet):
    """Asks its controller through ``create_requested`` (*Create…* or Return with a passphrase
    that passes), ``unlock_requested`` (*Unlock* or Return with a key file and a passphrase)
    and ``show_requested`` (*Show in Finder* after creating)."""

    create_requested = Signal()
    unlock_requested = Signal()
    show_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(_NEW_ICON, NEW_PAIR, parent)
        self.setObjectName("keySheet")
        self.subtitle.hide()  # the intro line in the body says what the sheet does
        self._form = Form.NEW
        self._is_busy = False
        self._is_research = False
        self._kind_problem: str | None = None  # why PQ-ready can't be made, said in the note
        self.cancel = QPushButton(CANCEL)
        self.cancel.setProperty("variant", "ghost")
        self.cancel.clicked.connect(self._close)
        self.primary = QPushButton(CREATE)
        self.primary.setProperty("variant", "primary")
        self.primary.clicked.connect(self._on_primary)
        self.kind = SegmentedControl(KINDS, tags={PQ_READY: EXPERIMENTAL})
        self.kind.setAccessibleName(KIND_LABEL)
        self.kind_note = label(KIND_NOTES[CLASSICAL], "muted", wrap=True)
        self.kind_row = column(
            label(KIND_LABEL, "itemName"), self.kind, self.kind_note, spacing=_KIND_SPACING
        )
        self.passphrase = PasswordField(noun="passphrase")
        self.private_key = PrivateKeyField()
        self.problem = WarningList(icon="x-circle", top_margin=0)  # names a file, or the rule
        self.saved = ElidedLabel("itemName", Qt.TextElideMode.ElideMiddle)  # a path
        self.show_button = QPushButton(SHOW_IN_FOLDER)
        self.show_button.setProperty("variant", "ghost")
        self.show_button.clicked.connect(self.show_requested)
        self.card = PublicKeyCard()
        self.warning = WarningList(top_margin=0)  # names the private key file

        self.new_form = column(
            label(NEW_INTRO, "sheetIntro", wrap=True),
            self.kind_row,
            column(
                label(PHRASE_LABEL, "itemName"),
                self.passphrase,
                label(NO_RECOVERY, "muted", wrap=True),
                spacing=_FORM_SPACING,
            ),
            spacing=_BODY_SPACING,
        )
        self.back_form = column(
            label(BACK_INTRO, "sheetIntro", wrap=True), self.private_key, spacing=_BODY_SPACING
        )
        self.saved_row = QWidget()
        saved = QHBoxLayout(self.saved_row)
        saved.setContentsMargins(0, 0, 0, 0)
        saved.setSpacing(10)
        saved.addWidget(icon_label("check-circle", theme.ACCENT, _SAVED_ICON_SIZE))
        saved.addWidget(self.saved, 1)
        saved.addWidget(self.show_button)
        self._connect()
        self._lay_out()
        self._show()

    def _connect(self) -> None:
        for edit in (self.passphrase.line_edit, self.passphrase.repeat_edit):
            edit.textChanged.connect(self._on_edit)
            edit.returnPressed.connect(self._on_primary)

        self.private_key.passphrase.textChanged.connect(self._on_edit)
        self.private_key.passphrase.returnPressed.connect(self._on_primary)
        self.private_key.changed.connect(self._on_edit)
        self.kind.changed.connect(self._show_kind_note)

    def _lay_out(self) -> None:
        header = QWidget()
        header_layout = QVBoxLayout(header)
        header_layout.setContentsMargins(24, 18, 24, 14)
        header_layout.addLayout(self.header_row(self.cancel, self.primary))
        body = QWidget()
        body.setObjectName("keySheetBody")
        body.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        body_layout = QVBoxLayout(body)
        body_layout.setContentsMargins(28, 22, 28, 28)
        body_layout.setSpacing(_BODY_SPACING)

        for widget in (
            self.new_form,
            self.back_form,
            self.problem,
            self.saved_row,
            self.card,
            self.warning,
        ):
            body_layout.addWidget(widget)

        body_layout.addStretch(1)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(header)
        layout.addWidget(body, 1)

    # — opening —

    def open_new(self, opener: QWidget | None, minimum: int, *, is_research: bool) -> None:
        """The new key pair's form, whose passphrase needs ``minimum``, the mode's password
        strength (Standard's very strong, or Research's ``crypto.minpw``). Research mode asks
        for the kind, classical each time it opens; PQ-ready is off with the service's reason
        on a build without ML-KEM."""
        self.forget()
        self._form = Form.NEW
        self._is_research = is_research
        self.set_heading(_NEW_ICON, NEW_PAIR)
        self.passphrase.require_mode_minimum(minimum, is_research=is_research)
        self._show_kinds(service.post_quantum_reason(is_research=True) if is_research else None)
        self._show()
        self._cover(opener)
        self._focus_form()

    def open_get_back(self, opener: QWidget | None) -> None:
        """The form that unlocks a private key file for its public key."""
        self.forget()
        self._form = Form.BACK
        self.set_heading(_BACK_ICON, GET_BACK)
        self._show()
        self._cover(opener)
        self._focus_form()

    def _show_kinds(self, problem: str | None) -> None:
        """Classical, and PQ-ready off for ``problem``, which the note then says too: a
        disabled segment's tooltip is out of the keyboard's reach."""
        self._kind_problem = problem
        self.kind_row.setVisible(self._is_research)
        self.kind.set_value(CLASSICAL)
        pq_ready = self.kind.button(PQ_READY)
        pq_ready.setEnabled(problem is None)
        pq_ready.setToolTip(problem or "")
        pq_ready.setAccessibleDescription(problem or "")
        self._show_kind_note(CLASSICAL)

    def _show_kind_note(self, kind: str) -> None:
        problem = self._kind_problem
        self.kind_note.setText(KIND_NOTES[kind] if problem is None else sentence(problem))

    # — the controller's —

    def key_kind(self) -> service.KeyKind:
        """The kind of key pair to create: classical, unless Research mode chose PQ-ready."""
        is_pq_ready = self._is_research and self.kind.value() == PQ_READY

        return service.KeyKind.POST_QUANTUM if is_pq_ready else service.KeyKind.CLASSICAL

    def is_ready(self) -> bool:
        """Whether *Create…* or *Unlock* can run: a passphrase typed twice that passes the
        mode's minimum, or a key file and its passphrase."""
        if self._form is Form.BACK:
            return self.private_key.path() is not None and bool(self.private_key.passphrase.text())

        field = self.passphrase

        return bool(field.text()) and field.is_confirmed() and field.is_strong_enough()

    def set_busy(self, is_busy: bool) -> None:
        """While a key is derived the form can't change and the sheet can't close. Disabling
        the field that had the focus loses it, with nothing enabled around the sheet to take
        it: once idle, the form's input has it again, so typing and Esc reach the sheet."""
        self._is_busy = is_busy
        self.cancel.setEnabled(not is_busy)
        self.new_form.setEnabled(not is_busy)
        self.back_form.setEnabled(not is_busy)
        idle, busy = (CREATE, CREATING) if self._form is Form.NEW else (UNLOCK, UNLOCKING)
        self.primary.setText(busy if is_busy else idle)
        self._refresh()

        if not is_busy:
            self._focus_form()

    def show_problem(self, problem: str | None, *, is_wrong_passphrase: bool = False) -> None:
        """``problem`` under the form; a passphrase that didn't unlock gets the error border."""
        self.problem.set_messages(() if problem is None else (problem,))
        self.problem.setVisible(problem is not None)
        self.private_key.show_wrong_passphrase(is_wrong_passphrase)

    def show_created(self, key: service.PublicKey, path: Path) -> None:
        """The key pair saved: the private key at ``path``, and its public key."""
        self._forget_passphrases()
        self.set_heading(_NEW_ICON, PAIR_CREATED)
        self.saved.setText(SAVED_TO.format(path=display_path(path)))
        self.saved.setToolTip(plain_tooltip(str(path)))
        self.warning.set_messages([LOSS_WARNING.format(file=path.name)])
        self._show_result(key, path, is_created=True)

    def show_got_back(self, key: service.PublicKey, key_file: Path) -> None:
        """``key_file`` unlocked: its public key."""
        self._forget_passphrases()
        self._show_result(key, key_file, is_created=False)

    def forget(self) -> None:
        """Forget the passphrases, the key file and the public key shown."""
        self._forget_passphrases()

        # The next passphrase starts masked: the dice, or the user, showed the last one.
        for edit in (self.passphrase.line_edit, self.private_key.passphrase):
            edit.visibility_toggle.setChecked(False)

        self.private_key.clear()
        self.card.clear()
        self.show_problem(None)

    # — states —

    def _close(self) -> None:
        """Done, Cancel and Esc close it, but not while busy: the key being derived can't stop
        half-way, and the form would be gone when it ends."""
        if self._is_busy:
            return

        super()._close()
        self.forget()

    def _on_primary(self) -> None:
        if self.primary.isHidden() or not self.primary.isEnabled():  # the result, or not ready
            return

        if self._form is Form.NEW:
            self.create_requested.emit()
        else:
            self.unlock_requested.emit()

    def _on_edit(self) -> None:
        """An edit of the form drops what went wrong with what it held before."""
        if self.problem.messages():
            self.show_problem(None)

        self._refresh()

    def _focus_form(self) -> None:
        """The new pair's passphrase, or the private key's while its file is chosen, else
        *Open…*."""
        if self._form is Form.NEW:
            self.passphrase.line_edit.setFocus(Qt.FocusReason.OtherFocusReason)
        elif self.private_key.path() is None:
            self.private_key.open_button.setFocus(Qt.FocusReason.OtherFocusReason)
        else:
            self.private_key.passphrase.setFocus(Qt.FocusReason.OtherFocusReason)

    def _forget_passphrases(self) -> None:
        """``setText`` drops the undo history, which ``clear`` keeps for Cmd+Z."""
        for edit in (
            self.passphrase.line_edit,
            self.passphrase.repeat_edit,
            self.private_key.passphrase,
        ):
            edit.setText("")

    def _show_result(self, key: service.PublicKey, key_file: Path, *, is_created: bool) -> None:
        self.card.show_key(key, key_file)
        self.show_problem(None)
        self._show(is_result=True, is_created=is_created)
        self.card.copy_button.setFocus(Qt.FocusReason.OtherFocusReason)

    def _show(self, *, is_result: bool = False, is_created: bool = False) -> None:
        """The form, or the result: the card, and after creating the saved line and the
        warning. The form's header has Cancel and its action, the result's Done."""
        self.new_form.setVisible(not is_result and self._form is Form.NEW)
        self.back_form.setVisible(not is_result and self._form is Form.BACK)
        self.cancel.setVisible(not is_result)
        self.primary.setVisible(not is_result)
        self.done.setVisible(is_result)
        self.saved_row.setVisible(is_created)
        self.card.setVisible(is_result)
        self.warning.setVisible(is_created)

        if not is_result:
            self.primary.setText(CREATE if self._form is Form.NEW else UNLOCK)

        self._refresh()

    def _refresh(self) -> None:
        self.primary.setEnabled(not self._is_busy and self.is_ready())
