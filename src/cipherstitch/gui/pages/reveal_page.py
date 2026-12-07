"""Reveal page: two steps (the file to reveal, the password), the error block when a reveal
finds nothing, the Options line (Standard finds the method by itself; Research names the
method, encryption and parameters the hiding used), the keyfile, the destination folder and
the result card."""

from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from PySide6.QtCore import QStandardPaths
from PySide6.QtWidgets import QComboBox, QHBoxLayout, QLineEdit, QVBoxLayout, QWidget

from cipherstitch import catalog, service
from cipherstitch.catalog import CipherId, CipherKey, MethodKey
from cipherstitch.errors import NoHiddenDataError, UnsupportedFormatError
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
    NOTES,
    ROW_LABELS,
    RevealChoices,
    reveal_tokens,
)
from cipherstitch.gui.pages.reveal_status import Failure, RevealState, failure, reveal_status
from cipherstitch.gui.widgets.common import CARRIER_ICONS, column, display_path, icon_button, label
from cipherstitch.gui.widgets.drop_card import DropCard
from cipherstitch.gui.widgets.error_block import ErrorBlock
from cipherstitch.gui.widgets.file_chip import FileChip
from cipherstitch.gui.widgets.keyfile import KeyfileField
from cipherstitch.gui.widgets.parameter_editor import ParameterScope
from cipherstitch.gui.widgets.parameters import ParametersRow, changes
from cipherstitch.gui.widgets.password import PasswordEdit
from cipherstitch.gui.widgets.result_card import ResultCard
from cipherstitch.gui.widgets.steps import StepHeader
from cipherstitch.gui.widgets.warning_list import WarningList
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
        """The password, and under it the error block of a reveal that found nothing."""
        self.password_step = StepHeader(2, "Password")
        self.password = PasswordEdit(STANDARD_PLACEHOLDER)
        self.error = ErrorBlock()

        return column(self.password_step, self.password, self.error, spacing=STEP_BODY_SPACING)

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
        the result card stays."""
        self._is_research = is_research
        self.close_options()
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
        """The parameters revealing with the method and encryption set here reads."""
        method, cipher = self._method(), self._cipher()
        groups = registry.groups_for(method, is_encrypted=cipher != CipherId.NONE)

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
        self._show_password_step()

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
        self._show_password_step()
        self._show_options()

        if not self.footer.is_working:
            self._show_status(
                reveal_status(RevealState(has_file, self._problem, self._is_revealed))
            )

        self.footer.primary.setEnabled(has_file)

    def _show_password_step(self) -> None:
        self.password_step.set_done(bool(self.password.text()) and not self._is_plain())

    def _show_options(self) -> None:
        """The tokens, and Research's Parameters row for the parameters revealing reads.
        Standard lists no groups: listing DCT's or LSB's cost functions loads the
        extensions."""
        choices = RevealChoices(
            is_research=self._is_research,
            is_encrypted=not self._is_plain(),
            has_keyfile=self.keyfile.path() is not None,
            output_dir=self._output_dir,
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

        self.option_control.show_tokens(reveal_tokens(choices), NOTES)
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

    def _show_failure(self, shown: Failure) -> None:
        """The error block; the password's border too when it may be the cause."""
        self.error.show_error(shown.title, shown.hints)
        theme.set_property(self.password, "error", shown.is_not_found and not self._is_plain())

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

        if carrier_path is None:
            return

        output_dir = self._output_dir
        password = self.password.text() or None
        keyfile = self.keyfile.path() if self.keyfile.isEnabled() else None
        research = self.research_reveal() if self._is_research else None
        self._inputs = (password, research)
        self._problem = None
        self._clear_error()
        self._show_result_card(visible=False)
        self.close_options()
        self._run(
            lambda report: service.reveal(
                carrier_path, output_dir, password, report, research, keyfile
            )
        )

    def _finish(self) -> None:
        super()._finish()
        # The form ignores changes while working, such as switching Research mode
        self._refresh()
        self._show_waiting_notice()

    def _on_succeeded(self, result: object) -> None:
        if not isinstance(result, service.RevealResult):
            return

        self._result = result
        self.result_card.show_result(
            result.path, result.size, is_verified=result.is_integrity_verified
        )
        # A success card alone would read as if the password had checked the file.
        is_unused = self._inputs[0] is not None and result.cipher == CipherId.NONE
        self.result_warning.set_messages([UNENCRYPTED_WARNING] if is_unused else [])
        self.result_warning.setVisible(is_unused)
        self._show_result_card(visible=True)
        self._refresh()

    def _on_failed(self, error: Exception) -> None:
        """Nothing found is one error whatever the cause, in the error block with what to
        check for the reveal that ran; a payload found damaged says so there alone. Any
        other failure goes to the footer."""
        if isinstance(error, NoHiddenDataError):
            self._show_failure(failure(error, *self._inputs))
        else:
            self._problem = error_message(error)
            self._refresh()

    def _show_result(self) -> None:
        if self._result is not None:
            show_in_folder(self._result.path)
