"""Reveal page: two steps (the file to reveal, and what unlocks it: the password or your
private key), the error block when a reveal finds nothing or the key doesn't unlock, the
Options line (Standard finds the method by itself; Research names the method, encryption and
parameters the hiding used), the keyfile, the destination folder and the result card."""

from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from PySide6.QtCore import QStandardPaths
from PySide6.QtWidgets import QComboBox, QHBoxLayout, QLineEdit, QVBoxLayout, QWidget

from cipherstitch import catalog, service
from cipherstitch.catalog import CipherId, CipherKey, MethodKey
from cipherstitch.errors import NoHiddenDataError, UnlockError, UnsupportedFormatError
from cipherstitch.gui import theme
from cipherstitch.gui.file_dialogs import existing_folder, open_file_name
from cipherstitch.gui.pages.base import (
    STEP_BODY_SPACING,
    STEP_SPACING,
    OperationPage,
    error_message,
    show_in_folder,
    unreadable,
)
from cipherstitch.gui.pages.hide_options import CIPHER, KEYFILE, METHOD, PARAMETERS, SAVE
from cipherstitch.gui.pages.hide_status import Status
from cipherstitch.gui.pages.options_control import OptionsControl
from cipherstitch.gui.pages.reveal_options import (
    NEXT_REVEAL,
    NO_SETTINGS,
    NO_SETTINGS_NOTE,
    ROW_LABELS,
    RevealChoices,
    reveal_notes,
    reveal_tokens,
)
from cipherstitch.gui.pages.reveal_secret import (
    GIVEN,
    KEY_EXCHANGES,
    KeyReveal,
    RevealSecret,
    show_no_encryption,
)
from cipherstitch.gui.pages.reveal_status import (
    Failure,
    RevealState,
    failure,
    is_ready,
    key_failure,
    reveal_status,
    unlock_failure,
)
from cipherstitch.gui.widgets.common import CARRIER_ICONS, column, display_path, icon_button, label
from cipherstitch.gui.widgets.drop_card import DropCard
from cipherstitch.gui.widgets.file_chip import FileChip
from cipherstitch.gui.widgets.keyfile import KeyfileField
from cipherstitch.gui.widgets.parameter_editor import ParameterScope
from cipherstitch.gui.widgets.parameters import ParametersRow, changes
from cipherstitch.gui.widgets.result_card import ResultCard
from cipherstitch.gui.widgets.steps import StepHeader
from cipherstitch.gui.widgets.warning_list import WarningList
from cipherstitch.gui.worker import Job
from cipherstitch.params import registry
from cipherstitch.params.profile import Profile
from cipherstitch.params.settings import STANDARD as STANDARD_SETTINGS
from cipherstitch.params.settings import Settings
from cipherstitch.sizes import format_size

DROP_TITLE = "Drop the file you received, or click to choose"
STANDARD_DROP_NOTE = "CipherStitch finds the method by itself"
RESEARCH_DROP_NOTE = "Research reveals with the method set in Options"
STANDARD_PLACEHOLDER = "Password, or leave empty if it wasn't encrypted"
RESEARCH_PLACEHOLDER = "The password used for hiding"
PLAIN_PLACEHOLDER = "No password needed. Encryption is off in Options."
UNENCRYPTED_WARNING = (
    "The file was hidden without encryption, so the password was not used and nothing proves "
    "who hid it or that it is unchanged."
)
KEY_UNENCRYPTED_WARNING = (  # a reveal with the private key tries plain frames first too
    "The file was hidden without encryption, not for your key, so nothing proves who hid it "
    "or that it is unchanged."
)

Inputs = tuple[str | None, service.ResearchReveal | None]  # a reveal's password and choices


def _fill(combo: QComboBox, entries: Sequence[catalog.Method | catalog.Cipher], index: int) -> None:
    """``entries`` as "name · tier", the one at ``index`` chosen."""
    combo.clear()

    for entry in entries:
        combo.addItem(f"{entry.name} · {entry.tier}")

    combo.setCurrentIndex(index)


class RevealPage(OperationPage):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__("Reveal", "lock-key-open", parent)
        self.carrier_path: Path | None = None
        self._result: service.RevealResult | None = None
        self._is_research = False
        self._is_revealed = False  # the result card shows
        self._problem: str | None = None  # why the file was refused or the last reveal failed
        self._settings: Settings = STANDARD_SETTINGS  # Research's, kept while in Standard
        self._methods: tuple[MethodKey, ...] = ()
        self._ciphers: tuple[CipherKey, ...] = ()
        self._inputs: Inputs = (None, None)  # those of the last reveal
        self._used_key = False  # the last reveal was with the private key
        self._unlocking: KeyReveal | None = None  # the running reveal that unlocks the key
        self._notice_waits = False  # a refused profile's notice, shown once the page is idle
        downloads = QStandardPaths.writableLocation(
            QStandardPaths.StandardLocation.DownloadLocation
        )
        self._output_dir = Path(downloads)
        self._build_form()
        self._connect()
        self.set_research(False)

    # — layout —

    def _build_form(self) -> None:
        steps = QVBoxLayout()
        steps.setSpacing(STEP_SPACING)

        for block in (self._file_step(), self._password_step(), self._options_line()):
            steps.addWidget(block)

        self.result_card = ResultCard()
        self.result_warning = WarningList(top_margin=0)  # a password typed for a plain payload
        self._result_row = column(self.result_card, self.result_warning, spacing=STEP_BODY_SPACING)
        steps.addWidget(self._result_row)
        self.body_layout.insertLayout(0, steps)  # the base's form grid stays empty
        self._show_result_card(visible=False)

    def _file_step(self) -> QWidget:
        self.file_step = StepHeader(1, "File to reveal")
        self.carrier_drop = DropCard("file-magnifying-glass", DROP_TITLE, STANDARD_DROP_NOTE)
        self.carrier_chip = FileChip()

        return column(
            self.file_step, self.carrier_drop, self.carrier_chip, spacing=STEP_BODY_SPACING
        )

    def _password_step(self) -> QWidget:
        """*Unlock with*: the password or the private key, and under them the error block of
        a reveal that found nothing or a key that didn't unlock."""
        self._secret = RevealSecret()
        self.password_step = self._secret.step
        self.unlock = self._secret.unlock
        self.password = self._secret.password
        self.private_key = self._secret.private_key
        self.make_key_pair = self._secret.make_key_pair  # the window opens the Keys sheet
        self.error = self._secret.error

        return self._secret.widget

    def _options_line(self) -> QWidget:
        """The option rows, at home in the Options sheet, and the line of their tokens.
        Research's note that files carry no settings follows its rows in the sheet."""
        self.method = QComboBox()
        self.guard_wheel(self.method)
        self.cipher = QComboBox()
        self.guard_wheel(self.cipher)
        self.parameters = ParametersRow(is_reveal=True)
        self.keyfile = KeyfileField(can_create=False)
        self.output_dir = QLineEdit(display_path(self._output_dir), readOnly=True)
        browse = icon_button("folder-open", self._choose_output_dir, "Choose folder")
        save_row = QWidget()
        save_layout = QHBoxLayout(save_row)
        save_layout.setContentsMargins(0, 0, 0, 0)
        save_layout.setSpacing(8)
        save_layout.addWidget(self.output_dir, 1)
        save_layout.addWidget(browse)
        self.no_settings_note = label(NO_SETTINGS_NOTE, "muted", wrap=True)
        self.option_control = OptionsControl(self, lambda: NEXT_REVEAL)
        control = self.option_control
        rows: dict[str, QWidget] = {
            METHOD: self.method,
            CIPHER: self.cipher,
            PARAMETERS: self.parameters,
            KEYFILE: self.keyfile,
            SAVE: save_row,
        }

        for option_id, option_row in rows.items():
            control.add_row(option_id, ROW_LABELS[option_id], option_row)

            if option_id == PARAMETERS:  # no token: never borrowed
                control.sheet.add_row(NO_SETTINGS, "", self.no_settings_note)

        return control.line

    def _connect(self) -> None:
        self.carrier_drop.clicked.connect(self._choose_carrier)
        self.carrier_chip.change_requested.connect(self._choose_carrier)
        self.password.textChanged.connect(self._on_password)
        self.password.returnPressed.connect(self.trigger_action)
        self.unlock.changed.connect(self._on_unlock_choice)
        self.private_key.changed.connect(self._on_private_key)
        self.private_key.passphrase.textChanged.connect(self._on_private_key)
        self.private_key.passphrase.returnPressed.connect(self.trigger_action)
        self.method.activated.connect(lambda _index: self._refresh())
        self.cipher.activated.connect(lambda _index: self._on_cipher())
        self.parameters.profile_loaded.connect(self._use_profile)
        self.parameters.cleared.connect(lambda: self.set_settings(STANDARD_SETTINGS))
        self.keyfile.changed.connect(self._on_keyfile)
        # A file refused in a popover's row: the popover shows the reason in place
        self.keyfile.problem_shown.connect(lambda: self.option_control.show_again(KEYFILE))
        self.parameters.notice_shown.connect(lambda: self.option_control.show_again(PARAMETERS))
        self.result_card.show_button.clicked.connect(self._show_result)

    # — public: used by the window and drag and drop —

    def set_carrier_file(self, path: Path) -> None:
        self._show_result_card(visible=False)
        self._clear_error()
        self._problem = None
        self._use_carrier(path)

    def set_output_dir(self, path: Path) -> None:
        """Save revealed files in ``path``."""
        self._output_dir = path
        self.output_dir.setText(display_path(path))
        self._refresh()  # the Save to token

    def close_options(self) -> None:
        """Close an option's popover and the Options sheet: the page or the mode changes."""
        self.option_control.close()

    def takes_private_key(self, path: Path) -> bool:
        """Whether a file dropped on the window can be the private key: a .cskey file while
        revealing with one."""
        return self._secret.takes_key_file(path.suffix, is_encrypted=not self._is_plain())

    def set_private_key_file(self, path: Path) -> None:
        self.private_key.set_file(path)

    def forget_private_key(self) -> None:
        """Forget the private key, its file and passphrase too: the window is closing. A
        running reveal's key is dropped with it (``_on_private_key``)."""
        self.private_key.clear()

    def load_profile(self, path: Path) -> None:
        """A profile opened with the app, in Research mode. One that can't be used opens the
        Options sheet, whose Parameters row says why: out of sight otherwise. While a reveal
        runs, the sheet waits for it to end, since it would cover Cancel."""
        self.parameters.load_file(path)
        self._notice_waits = self._is_research and bool(self.parameters.notice.messages())
        self._show_waiting_notice()

    def _show_waiting_notice(self) -> None:
        """The Options sheet for a refused profile, once the page is idle, unless Research
        mode or the page has been left meanwhile."""
        if not self._notice_waits or self.footer.is_working:
            return

        self._notice_waits = False

        if self._is_research and self.isVisibleTo(self.window()):
            self.option_control.open_sheet(self.option_control.line.button(PARAMETERS))

    # — public: Research mode —

    def set_research(self, is_research: bool) -> None:
        """Research mode reveals with only the method, encryption and parameters set in
        Options, and offers the extensions' too. The file is checked again for the mode, and
        the result card stays. An unlocked private key is locked again, and a running
        reveal's key is dropped: a key lasts for one mode."""
        self._is_research = is_research
        self.close_options()
        self._unlocking = None
        self.private_key.lock()
        note = RESEARCH_DROP_NOTE if is_research else STANDARD_DROP_NOTE
        self.carrier_drop.subtitle.setText(note)
        self.carrier_drop.setAccessibleDescription(note)
        self._clear_error()
        self._problem = None  # a reason the other mode gave, say for a dropped file
        self._show_ciphers()
        self._take_carrier(self.carrier_path)
        self._on_cipher()

    def set_settings(self, settings: Settings) -> None:
        """Research mode's parameters; Standard mode ignores them."""
        self._settings = settings
        self._refresh()

    def _use_profile(self, loaded: Profile) -> None:
        """A profile fills the method (if the file type can hold it), the encryption and the
        parameters."""
        if loaded.method in self._methods:
            self.method.setCurrentIndex(self._methods.index(loaded.method))

        if loaded.cipher in self._ciphers:
            self.cipher.setCurrentIndex(self._ciphers.index(loaded.cipher))

        self._settings = loaded.settings
        self._on_cipher()

    def research_reveal(self) -> service.ResearchReveal:
        """What a Research reveal tries: the method, encryption and parameters set here."""
        return service.ResearchReveal(self._method(), self._cipher(), self._settings)

    def parameter_scope(self) -> ParameterScope:
        """The parameters revealing with the method and encryption set here reads: with the
        private key, none of a password's key derivation."""
        method, cipher = self._method(), self._cipher()
        groups = registry.groups_for(
            method, is_encrypted=cipher != CipherId.NONE, has_password=not self._uses_key()
        )

        return ParameterScope(method, cipher, groups, self._settings, is_reveal=True)

    # — state —

    def _use_carrier(self, path: Path | None) -> None:
        self._take_carrier(path)
        self._refresh()

    def _take_carrier(self, path: Path | None) -> None:
        """``path`` as the file to reveal, and the methods that may have hidden a payload in
        it. A file the mode can't reveal from is dropped with the reason: one only an
        extension writes, say."""
        self.carrier_path = path

        if path is not None and (error := self._show_carrier(path)) is not None:
            self.carrier_path = None
            self._problem = error

        self._show_methods()

    def _show_carrier(self, path: Path) -> str | None:
        """Show ``path`` in the chip; the error message if no method can have hidden a
        payload in a file like it."""
        is_research = self._is_research
        carrier = service.carrier_for_path(path, is_research=is_research)
        icon = "file" if carrier is None else CARRIER_ICONS[carrier.kind]

        try:
            size = path.stat().st_size
        except OSError as exc:
            self.carrier_chip.set_file(icon, path.name, "Unreadable file")

            return unreadable(path, exc)

        self.carrier_chip.set_file(
            icon, path.name, f"{display_path(path.parent)} · {format_size(size)}"
        )

        try:
            service.reveal_methods(path, is_research=is_research)
        except UnsupportedFormatError as exc:
            return str(exc)

        return None

    def _method(self) -> MethodKey:
        return self._methods[self.method.currentIndex()]

    def _cipher(self) -> CipherKey:
        return self._ciphers[self.cipher.currentIndex()]

    def _is_plain(self) -> bool:
        """Research's No encryption: a plain frame, which takes no password or keyfile."""
        return self._is_research and self._cipher() == CipherId.NONE

    def _uses_key(self) -> bool:
        return self._secret.uses_key(is_encrypted=not self._is_plain())

    def _show_methods(self) -> None:
        """The methods that may have hidden a payload in the file, the extensions' too in
        Research mode. The chosen one stays if it can have, else the first is chosen."""
        chosen = self._method() if self._methods else None
        self._methods = service.reveal_methods(self.carrier_path, is_research=self._is_research)
        index = self._methods.index(chosen) if chosen in self._methods else 0
        _fill(self.method, [catalog.method(method) for method in self._methods], index)

    def _show_ciphers(self) -> None:
        """Every built-in cipher, then in Research mode the extensions'. The chosen one stays
        if it is still listed, else the default is chosen. Standard mode shows no Encryption
        option but keeps the built-ins, so Research mode finds its choice again."""
        chosen = self._cipher() if self._ciphers else catalog.DEFAULT_CIPHER
        entries: Sequence[catalog.Cipher] = catalog.CIPHERS

        if self._is_research:
            entries = [catalog.cipher(cipher) for cipher in service.mode_ciphers(is_research=True)]

        self._ciphers = tuple(entry.id for entry in entries)
        index = self._ciphers.index(chosen if chosen in self._ciphers else catalog.DEFAULT_CIPHER)
        _fill(self.cipher, entries, index)

    def _on_cipher(self) -> None:
        """A plain frame takes no password or keyfile, and the cipher decides the parameter
        groups."""
        is_plain = self._is_plain()
        self.password.setEnabled(not is_plain)
        self.keyfile.setEnabled(not is_plain)

        mode = RESEARCH_PLACEHOLDER if self._is_research else STANDARD_PLACEHOLDER
        self.password.setPlaceholderText(PLAIN_PLACEHOLDER if is_plain else mode)
        self._refresh()

    def _on_password(self) -> None:
        self._clear_error()
        self._secret.show(is_encrypted=not self._is_plain())

    def _on_unlock_choice(self, choice: str) -> None:
        """The password locks an unlocked private key again; the key file stays chosen."""
        if choice == GIVEN:
            self._unlocking = None
            self.private_key.lock()

        self._clear_error()
        self._refresh()  # shows the chosen side first: a hidden field takes no focus
        self._secret.focus_chosen()

    def _on_private_key(self) -> None:
        """A key file chosen, cleared or unlocked, or its passphrase typed. A cleared key goes
        with the key a running reveal may unlock."""
        if self.private_key.path() is None:
            self._unlocking = None

        self._clear_error()
        self._refresh()

    def _on_keyfile(self) -> None:
        self._clear_error()
        self._refresh()  # the Keyfile token

    def _refresh(self) -> None:
        """The file's card, the Options, the steps' checks, the footer's status and whether
        Reveal can run."""
        has_file = self.carrier_path is not None
        self.carrier_drop.setVisible(not has_file)
        self.carrier_chip.setVisible(has_file)
        self.file_step.set_done(has_file)
        self._secret.show(is_encrypted=not self._is_plain())
        show_no_encryption(self.cipher, self._ciphers, is_refused=self._uses_key())
        self._show_options()
        state = self._state()

        if not self.footer.is_working:
            self._show_status(reveal_status(state))

        self.footer.primary.setEnabled(is_ready(state))

    def _state(self) -> RevealState:
        field = self.private_key

        return RevealState(
            has_file=self.carrier_path is not None,
            problem=self._problem,
            is_revealed=self._is_revealed,
            uses_key=self._uses_key(),
            has_key_file=field.path() is not None,
            is_unlocked=field.key() is not None,
            has_passphrase=bool(field.passphrase.text()),
        )

    def _show_options(self) -> None:
        """The tokens, and Research's Parameters row for the parameters revealing reads.
        Standard lists no groups: listing DCT's or LSB's cost functions loads the
        extensions."""
        choices = RevealChoices(
            is_research=self._is_research,
            is_encrypted=not self._is_plain(),
            has_keyfile=self.keyfile.path() is not None,
            output_dir=self._output_dir,
            uses_key=self._uses_key(),
        )

        if self._is_research:
            scope = self.parameter_scope()
            self.parameters.show_settings(scope.settings, scope.groups)
            choices = replace(
                choices,
                method=catalog.method(scope.method).name,
                cipher=catalog.cipher(scope.cipher).name,
                changed=len(changes(scope.settings, scope.groups)),
            )

        self.option_control.show_tokens(reveal_tokens(choices), reveal_notes(choices))
        self.option_control.sheet.set_row_visible(NO_SETTINGS, self._is_research)

    def _show_status(self, status: Status) -> None:
        self.footer.set_status(status.kind, status.text)

    def _show_result_card(self, *, visible: bool) -> None:
        self._is_revealed = visible
        self._result_row.setVisible(visible)

    def _clear_error(self) -> None:
        if not self.error.isHidden():
            self.error.clear()

        if self.password.property("error"):
            theme.set_property(self.password, "error", False)

        self.private_key.show_wrong_passphrase(False)

    def _show_failure(self, shown: Failure) -> None:
        """The error block; the border of the password or the passphrase too when it may be
        the cause."""
        self.error.show_error(shown.title, shown.hints)
        blames_password = shown.is_not_found and not self._is_plain() and not self._used_key
        theme.set_property(self.password, "error", blames_password)
        self.private_key.show_wrong_passphrase(shown.is_wrong_passphrase)

    # — dialogs —

    def _choose_carrier(self) -> None:
        suffixes = service.reveal_suffixes(is_research=self._is_research)
        patterns = " ".join(f"*{suffix}" for suffix in suffixes)
        chosen = open_file_name(self, "Choose file", "", f"Carrier files ({patterns})")

        if chosen:
            self.set_carrier_file(Path(chosen))

    def _choose_output_dir(self) -> None:
        chosen = existing_folder(self, "Save revealed file to", str(self._output_dir))

        if chosen:
            self.set_output_dir(Path(chosen))

    # — run —

    def _on_action(self) -> None:
        carrier_path = self.carrier_path

        if carrier_path is None or not is_ready(self._state()):
            return

        output_dir = self._output_dir
        uses_key = self._uses_key()
        # The cards decide: a password and a keyfile, or the private key alone.
        password = None if uses_key else self.password.text() or None
        keyfile = self.keyfile.path() if self.keyfile.isEnabled() and not uses_key else None
        research = self.research_reveal() if self._is_research else None
        self._inputs = (password, research)
        self._used_key = uses_key
        self._problem = None
        self._clear_error()
        self._show_result_card(visible=False)
        self.close_options()

        if uses_key:
            self._run(self._key_job(carrier_path, output_dir, research))
        else:
            self._run(
                lambda report: service.reveal(
                    carrier_path, output_dir, password, report, research, keyfile
                )
            )

    def _key_job(
        self, carrier_path: Path, output_dir: Path, research: service.ResearchReveal | None
    ) -> Job:
        """A reveal with the private key, unlocking its file first while it is locked."""

        def reveal(
            key: service.PrivateKey, report: service.ProgressCallback
        ) -> service.RevealResult:
            return service.reveal(carrier_path, output_dir, None, report, research, private_key=key)

        job, self._unlocking = self._secret.key_job(reveal, research)

        return job

    def _take_unlocked_key(self) -> KeyReveal | None:
        """Keep the key the reveal that ended unlocked, for the next ones: its passphrase
        goes. The reveal's unlocking, if it had one."""
        unlocking, self._unlocking = self._unlocking, None

        if unlocking is not None and unlocking.key is not None:
            self.private_key.set_unlocked(unlocking.key)

        return unlocking

    def _cancel(self) -> None:
        """The cancelled reveal's job lives on until it reaches its next step, but its key
        never comes back here."""
        super()._cancel()
        self._unlocking = None

    def _finish(self) -> None:
        super()._finish()
        # The form ignores changes while working, such as switching Research mode
        self._refresh()
        self._show_waiting_notice()

    def _on_succeeded(self, result: object) -> None:
        self._take_unlocked_key()

        if not isinstance(result, service.RevealResult):
            return

        self._result = result
        exchange = None if result.key_exchange is None else KEY_EXCHANGES[result.key_exchange]
        self.result_card.show_result(
            result.path, result.size, is_verified=result.is_integrity_verified, exchange=exchange
        )
        # A success card alone would read as if the password or the key had checked the file.
        is_plain = result.cipher == CipherId.NONE
        warning = KEY_UNENCRYPTED_WARNING if self._used_key else UNENCRYPTED_WARNING
        is_unused = is_plain and (self._used_key or self._inputs[0] is not None)
        self.result_warning.set_messages([warning] if is_unused else [])
        self.result_warning.setVisible(is_unused)
        self._show_result_card(visible=True)
        self._refresh()

    def _on_failed(self, error: Exception) -> None:
        """Nothing found is one error whatever the cause, in the error block with what to
        check for the reveal that ran; a payload found damaged says so there alone, and so
        does a private key that didn't unlock. Any other failure goes to the footer. A key
        that unlocked stays unlocked, whatever the reveal found."""
        unlocking = self._take_unlocked_key()
        key = self.private_key.key()

        if isinstance(error, UnlockError) and unlocking is not None:
            self._show_failure(unlock_failure(unlocking.path.name))
        elif isinstance(error, NoHiddenDataError) and self._used_key:
            fingerprint = None if key is None else key.public_key().fingerprint
            self._show_failure(key_failure(error, fingerprint, self._inputs[1]))
        elif isinstance(error, NoHiddenDataError):
            self._show_failure(failure(error, *self._inputs))
        else:
            self._problem = error_message(error)

        self._refresh()

    def _show_result(self) -> None:
        if self._result is not None:
            show_in_folder(self._result.path)
