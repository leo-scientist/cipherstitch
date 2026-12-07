"""Hide page: three steps (what to hide, the carrier, who can open it: a password or their
public key), the Options line for the method, encryption, keyfile or key exchange, Research
parameters and destination, and a footer that says what is next."""

from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QVBoxLayout,
    QWidget,
)

from cipherstitch import catalog, ciphers, service
from cipherstitch.catalog import CarrierKind, CipherId
from cipherstitch.errors import CipherStitchError
from cipherstitch.gui.file_dialogs import open_file_name
from cipherstitch.gui.pages import hide_options
from cipherstitch.gui.pages.base import (
    STEP_BODY_SPACING,
    STEP_SPACING,
    OperationPage,
    error_message,
    show_in_folder,
    unreadable_file,
)
from cipherstitch.gui.pages.hide_carrier import HideCarrier
from cipherstitch.gui.pages.hide_options import HideChoices, hide_notes, hide_tokens
from cipherstitch.gui.pages.hide_output import HideOutput
from cipherstitch.gui.pages.hide_secret import HideSecret
from cipherstitch.gui.pages.hide_status import (
    HideState,
    Status,
    StatusKind,
    carrier_kinds,
    hide_status,
    is_ready,
    is_secret_ready,
    too_big,
    too_large,
)
from cipherstitch.gui.pages.options_control import OptionsControl
from cipherstitch.gui.widgets.capacity import CapacityMeter
from cipherstitch.gui.widgets.cipher_picker import CipherField
from cipherstitch.gui.widgets.common import CARRIER_ICONS, column, icon_button
from cipherstitch.gui.widgets.drop_card import DropCard
from cipherstitch.gui.widgets.file_chip import FileChip
from cipherstitch.gui.widgets.keyfile import KeyfileField
from cipherstitch.gui.widgets.method_picker import MethodField
from cipherstitch.gui.widgets.parameter_editor import ParameterScope
from cipherstitch.gui.widgets.parameters import ParametersRow, changes
from cipherstitch.gui.widgets.recipient import PUBLIC_KEY_SUFFIX
from cipherstitch.gui.widgets.steps import StepHeader
from cipherstitch.gui.widgets.warning_list import WarningList
from cipherstitch.params import registry
from cipherstitch.params.model import Cover, Group, Kind, Param, Value
from cipherstitch.params.settings import STANDARD as STANDARD_SETTINGS
from cipherstitch.params.settings import Settings
from cipherstitch.payload import HiddenFile
from cipherstitch.sizes import format_size

TEXT_PAYLOAD_NAME = "message.txt"
TYPE_MESSAGE = "Type a message instead"
CHOOSE_FILE = "Choose a file instead"
_TEXT_MIN_HEIGHT = 90

Changes = list[tuple[Param, Value]]


class HidePage(OperationPage):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__("Hide", "lock-key", parent)
        self.payload_path: Path | None = None
        self._is_text = False
        self._kind = CarrierKind.IMAGE  # the carrier file's; images until one is chosen
        self._last_output: Path | None = None
        self._is_research = False
        self._settings: Settings = STANDARD_SETTINGS  # Research's, kept while in Standard
        self._state = HideState()

        self._build_form()
        self._carrier = HideCarrier(self, self.carrier_chip, self.options, self._set_carrier)
        self._carrier.compressions.idle.connect(self._settle)
        self._destination = HideOutput(
            self, self.output, self.output_format, self.options, lambda: self._carrier.path
        )
        self._connect()
        self.set_research(False)

    # — layout —

    def _build_form(self) -> None:
        steps = QVBoxLayout()
        steps.setSpacing(STEP_SPACING)

        for step in (self._payload_step(), self._carrier_step(), self._secret_step()):
            steps.addWidget(step)

        steps.addWidget(self._options_line())
        self.body_layout.insertLayout(0, steps)  # the base's form grid stays empty

    def _payload_step(self) -> QWidget:
        self.payload_step = StepHeader(1, "What to hide")
        self.payload_step.set_link(TYPE_MESSAGE, self._toggle_text_mode)
        self.payload_card = DropCard(
            "file-plus", "Drop a file here, or click to choose", "Any file. Its name is hidden too."
        )
        self.payload_chip = FileChip(remove_text="Remove file")
        self.text = QPlainTextEdit(placeholderText="Type or paste the message to hide")
        self.text.setMinimumHeight(_TEXT_MIN_HEIGHT)

        return column(
            self.payload_step,
            self.payload_card,
            self.payload_chip,
            self.text,
            spacing=STEP_BODY_SPACING,
        )

    def _carrier_step(self) -> QWidget:
        """The drop card, or the carrier's card: its chip, the capacity meter and the advice
        on what makes the payload easier to detect."""
        self.carrier_step = StepHeader(2, "Hide it in")
        self.carrier_drop = DropCard(
            "image",
            "Drop a photo or recording, or click to choose",
            "The file you'll share. It looks and sounds the same.",
        )
        self.carrier_chip = FileChip()
        self.capacity = CapacityMeter()
        self.advice = WarningList(top_margin=0)
        self.carrier_card = QFrame()
        self.carrier_card.setObjectName("carrierCard")
        fit = QVBoxLayout()
        fit.setContentsMargins(12, 0, 10, 12)
        fit.setSpacing(STEP_BODY_SPACING)
        fit.addWidget(self.capacity)
        fit.addWidget(self.advice)
        card = QVBoxLayout(self.carrier_card)
        card.setContentsMargins(0, 0, 0, 0)
        card.setSpacing(0)
        card.addWidget(self.carrier_chip)
        card.addLayout(fit)

        return column(
            self.carrier_step, self.carrier_drop, self.carrier_card, spacing=STEP_BODY_SPACING
        )

    def _secret_step(self) -> QWidget:
        self._secret = HideSecret()
        self.secret_step = self._secret.step
        self.lock = self._secret.lock
        self.password = self._secret.password
        self.recipient = self._secret.recipient
        self.no_encryption_warning = self._secret.no_encryption_warning

        return self._secret.widget

    def _options_line(self) -> QWidget:
        """The option rows, at home in the Options sheet, and the line of their tokens."""
        self.method = MethodField(catalog.CARRIERS[0].methods)
        self.cipher = CipherField()
        self.keyfile = KeyfileField(can_create=True)
        self.parameters = ParametersRow()
        self.output = QLineEdit(readOnly=True)
        self.output_format = QComboBox()
        self.output_format.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToContents)
        self.guard_wheel(self.output_format)
        browse = icon_button("folder-open", self._choose_output, "Choose where to save")
        save_row = QWidget()
        save_layout = QHBoxLayout(save_row)
        save_layout.setContentsMargins(0, 0, 0, 0)
        save_layout.setSpacing(8)
        save_layout.addWidget(self.output, 1)
        save_layout.addWidget(self.output_format)
        save_layout.addWidget(browse)
        self.option_control = OptionsControl(self, self._options_subtitle)
        rows: dict[str, QWidget] = {
            hide_options.METHOD: self.method,
            hide_options.CIPHER: self.cipher,
            hide_options.KEYFILE: self.keyfile,
            hide_options.KEY_EXCHANGE: self._secret.key_exchange,
            hide_options.PARAMETERS: self.parameters,
            hide_options.SAVE: save_row,
        }

        for option_id, option_row in rows.items():
            self.option_control.add_row(option_id, hide_options.ROW_LABELS[option_id], option_row)

        return self.option_control.line

    def _connect(self) -> None:
        self.payload_card.clicked.connect(self._choose_payload)
        self.payload_chip.remove_requested.connect(self._remove_payload)
        self.carrier_drop.clicked.connect(self._choose_carrier)
        self.carrier_chip.change_requested.connect(self._choose_carrier)
        self.method.method_changed.connect(self._on_method)
        self.text.textChanged.connect(self._refresh)
        self.cipher.cipher_changed.connect(self._refresh)
        self.password.line_edit.textChanged.connect(self._refresh)
        self.password.repeat_edit.textChanged.connect(self._refresh)
        self.lock.changed.connect(self._on_lock)
        self.recipient.changed.connect(self._refresh)
        self._secret.exchange.changed.connect(self._refresh)
        self.keyfile.changed.connect(self._refresh)
        # A file refused in a popover's row: the popover shows the reason in place
        self.keyfile.problem_shown.connect(
            lambda: self.option_control.show_again(hide_options.KEYFILE)
        )
        self.parameters.notice_shown.connect(
            lambda: self.option_control.show_again(hide_options.PARAMETERS)
        )
        self.password.line_edit.returnPressed.connect(self.trigger_action)
        self.password.repeat_edit.returnPressed.connect(self.trigger_action)
        self.footer.show_in_folder_requested.connect(self._show_output)
        self.parameters.profile_loaded.connect(lambda loaded: self.set_settings(loaded.settings))
        self.parameters.cleared.connect(lambda: self.set_settings(STANDARD_SETTINGS))
        self.output_format.activated.connect(self._on_output_format)

    # — public: used by the window and drag and drop —

    def set_carrier_file(self, path: Path) -> bool:
        """Use ``path`` as the carrier: its kind decides the methods offered."""
        carrier = service.carrier_for_path(path, is_research=self._is_research)

        if carrier is None:
            self.footer.set_status(
                "warning", f"{path.suffix or path.name or path} is not a supported carrier"
            )

            return False

        reason = service.unavailable_carriers(is_research=self._is_research).get(carrier.kind)

        if reason is not None:
            self.footer.set_status("warning", reason)

            return False

        self._kind = carrier.kind
        self._use_carrier_file(path)

        return True

    def set_payload_file(self, path: Path) -> None:
        self.payload_path = path
        self._set_text_mode(False)

    def takes_public_key(self, path: Path) -> bool:
        """Whether a file dropped on the window can be their public key: a .cspub file while
        hiding for one."""
        is_key_file = path.suffix.lower() == PUBLIC_KEY_SUFFIX

        return is_key_file and self._secret.uses_key(is_encrypted=self.options().is_encrypted)

    def set_public_key_file(self, path: Path) -> None:
        self.recipient.set_file(path)

    def carrier_icon(self) -> str:
        return CARRIER_ICONS[self._kind]

    def carrier_suffixes(self) -> list[str]:
        """Every suffix the mode hides in, for the file dialog and the drop overlay."""
        is_research = self._is_research
        kinds = service.mode_carriers(is_research=is_research)
        suffixes = (s for k in kinds for s in service.carrier_suffixes(k, is_research=is_research))

        return list(dict.fromkeys(suffixes))

    def close_options(self) -> None:
        """Close an option's popover and the Options sheet: the page or the mode changes."""
        self.option_control.close()

    # — public: Research mode —

    def set_research(self, is_research: bool) -> None:
        """Offer what the mode does. Switching to Standard forgets a carrier it doesn't take
        and moves every other choice it does not offer to the first one it does: the first
        method that can run, the default cipher. Switching to Research keeps every choice."""
        self._is_research = is_research
        self.close_options()
        self._secret.reset_key_exchange()  # Hybrid again for a PQ-ready key in Research mode
        self._require_password_strength()
        self._forget_other_carrier()
        offered = service.mode_ciphers(is_research=is_research)

        if self.cipher.cipher().id not in offered:
            self.cipher.set_cipher(catalog.DEFAULT_CIPHER)

        self.cipher.set_ciphers([catalog.cipher(cipher) for cipher in offered])
        self.carrier_step.set_note(carrier_kinds(service.mode_carriers(is_research=is_research)))
        self._show_mode_methods(self._kind, self.carrier_path)
        self._set_carrier(self.carrier_path)  # the formats and the limit follow the mode

    def set_settings(self, settings: Settings) -> None:
        """Research mode's parameters; Standard mode ignores them."""
        self._settings = settings
        self._require_password_strength()
        self._set_carrier(self.carrier_path)  # the capacity follows the settings

    def _require_password_strength(self) -> None:
        """The strength the mode needs, as the service checks it, and why on hover. The meter
        names the key derivation the mode's settings use."""
        options = self.options()
        minimum = options.min_password_strength
        self.password.require_mode_minimum(minimum, is_research=options.is_research)
        self.password.set_kdf_name(service.kdf_name(options.mode_settings))

    # — state —

    @property
    def carrier_path(self) -> Path | None:
        return self._carrier.path

    def options(self) -> service.HideOptions:
        """A password and a keyfile, or their public key and the key exchange chosen: never
        both. The other side's input stays in its field, unused."""
        is_encrypted = self.cipher.cipher().id != CipherId.NONE
        uses_key = self._secret.uses_key(is_encrypted=is_encrypted)
        uses_password = is_encrypted and not uses_key
        password = self.password.text() if uses_password else None
        key = self.recipient.key() if uses_key else None

        return service.HideOptions(
            carrier=self._kind,
            method=self.method.method().id,
            cipher=self.cipher.cipher().id,
            password=password or None,
            is_research=self._is_research,
            settings=self._settings,
            keyfile=self.keyfile.path() if uses_password else None,
            recipient=key,
            post_quantum=self._secret.post_quantum(key, is_research=self._is_research),
        )

    def _payload(self) -> tuple[str, int] | None:
        if self._is_text:
            size = len(self.text.toPlainText().encode("utf-8"))

            return (TEXT_PAYLOAD_NAME, size) if size else None

        if self.payload_path is None or not self.payload_path.is_file():
            return None

        return self.payload_path.name, self.payload_path.stat().st_size

    def _set_text_mode(self, is_text: bool) -> None:
        """A message typed in the text box, or a file."""
        self._is_text = is_text
        self.payload_step.set_link(CHOOSE_FILE if is_text else TYPE_MESSAGE, self._toggle_text_mode)
        self._refresh()

        if is_text:
            self.text.setFocus()

    def _toggle_text_mode(self) -> None:
        self._set_text_mode(not self._is_text)

    def _remove_payload(self) -> None:
        self.payload_path = None
        self._refresh()

    def _forget_other_carrier(self) -> None:
        """Forget a carrier file of a kind the mode doesn't offer, or in Standard mode one
        whose suffix only an extension takes; without one, the kind is images again."""
        path = self.carrier_path
        carrier = (
            None if path is None else service.carrier_for_path(path, is_research=self._is_research)
        )
        offered = service.mode_carriers(is_research=self._is_research)

        if carrier is None or carrier.kind not in offered:
            self._carrier.path = None
            self._kind = CarrierKind.IMAGE
        else:
            self._kind = carrier.kind

    def _use_carrier_file(self, path: Path) -> None:
        """A newly chosen carrier file: a method that can run on it, and the output in its
        own format again (if the method can write it)."""
        self._destination.chosen_format = None
        self._show_mode_methods(self._kind, path)
        self._set_carrier(path)

    def _show_mode_methods(self, kind: CarrierKind, path: Path | None) -> None:
        """Offer the mode's methods for ``kind``. Keep the shown one if it can run on
        ``path``, else show the first one that can: a camera RAW, for one, is only for DCT."""
        is_research = self._is_research
        methods = [catalog.method(m) for m in service.mode_methods(kind, is_research=is_research)]
        unavailable = service.unavailable_methods(
            kind, path, is_research=is_research, settings=self._settings
        )
        usable = [method for method in methods if method.id not in unavailable]
        shown = self.method.method()

        if shown not in usable:
            listed = shown if shown in methods else methods[0]
            shown = next(iter(usable), listed)

        self.method.set_methods(methods, shown=shown)

    def _on_method(self) -> None:
        self._set_carrier(self.carrier_path)  # capacity depends on the method

    def _on_lock(self) -> None:
        self._refresh()  # shows the chosen side first: a hidden field takes no focus
        self._secret.focus_chosen()

    def _on_output_format(self, index: int) -> None:
        self._destination.on_format(index)
        self._refresh()  # the Save as token names the file

    def _set_carrier(self, path: Path | None) -> None:
        error = self._carrier.set_path(path)

        if self.carrier_path is None and self._kind is not CarrierKind.IMAGE:
            self._kind = CarrierKind.IMAGE  # images until a file is chosen, as at first
            self._show_mode_methods(self._kind, None)

        self._destination.suggest()
        self._refresh()

        if error is not None:
            self.footer.set_status("error", error)

    def has_tasks(self) -> bool:
        return super().has_tasks() or self._carrier.compressions.is_running

    def cancel_tasks(self) -> None:
        """Compressing has no steps to stop at, so it runs on, but its outcome is dropped."""
        super().cancel_tasks()
        self._carrier.compressions.cancel()

    def _refresh(self) -> None:
        if self.footer.is_working:
            return

        if self.carrier_path is not None and not self.carrier_path.is_file():
            self._set_carrier(self.carrier_path)  # gone since it was chosen: it says why

            return

        options = self.options()
        self._show_unavailable_options(options)
        changed = self._show_parameters(options)
        payload = self._payload()
        self._show_files(payload)
        is_compressing = self._carrier.is_compressing(self.carrier_path)
        estimate = self._show_capacity(options, payload, is_compressing=is_compressing)
        payload_path = None if self._is_text else self.payload_path
        reason = (
            unreadable_file(payload_path)  # gone since it was chosen
            or unreadable_file(options.keyfile)
            or service.unavailable_reason(options, self.carrier_path)
            or self._carrier.unusable_reason(self.carrier_path, options.method)
        )
        self._show_advice(options, estimate, can_hide=reason is None)

        if is_compressing and self.carrier_path is not None:
            # Starts it for a version written since
            self._carrier.show_compressing(self.carrier_path)

        self._show_tokens(options, changed)
        recipient = options.recipient
        self._show_state(
            HideState(
                has_payload=payload is not None,
                carrier=None if self._destination.path is None else self._carrier_name(),
                is_compressing=is_compressing,
                reason=reason,
                is_over=estimate is not None and estimate.excess > 0,
                is_encrypted=options.is_encrypted,
                has_password=bool(options.password),
                is_confirmed=self.password.is_confirmed(),
                is_strong_enough=self.password.is_strong_enough(),
                uses_key=self._secret.uses_key(is_encrypted=options.is_encrypted),
                recipient=None if recipient is None else service.short_fingerprint(recipient),
            )
        )

    def _carrier_name(self) -> str | None:
        return None if self.carrier_path is None else self.carrier_path.name

    def _show_state(self, state: HideState) -> None:
        """The steps' checks, the footer's status and whether Hide can run."""
        self._state = state
        self.payload_step.set_done(state.has_payload)
        self.carrier_step.set_done(state.carrier is not None)
        # No check without encryption: anyone who finds the payload can open it.
        is_done = state.is_encrypted and is_secret_ready(state)
        self._secret.show(is_encrypted=state.is_encrypted, is_done=is_done)
        self._show_status(hide_status(state))
        self.footer.primary.setEnabled(is_ready(state))

    def _show_status(self, status: Status) -> None:
        if status.kind is StatusKind.BUSY:
            self.footer.show_busy(status.text)
        else:
            is_done = status.kind is StatusKind.DONE
            self.footer.set_status(status.kind, status.text, can_show_in_folder=is_done)

    def _show_files(self, payload: tuple[str, int] | None) -> None:
        """The drop cards, or the chosen file's chip and the carrier's card."""
        has_file = not self._is_text and payload is not None
        self.payload_card.setVisible(not self._is_text and payload is None)
        self.payload_chip.setVisible(has_file)
        self.text.setVisible(self._is_text)

        if has_file and payload is not None:
            self.payload_chip.set_file("file", payload[0], format_size(payload[1]))

        self.carrier_drop.setVisible(self.carrier_path is None)
        self.carrier_card.setVisible(self.carrier_path is not None)

    def _show_unavailable_options(self, options: service.HideOptions) -> None:
        """Grey out the offered methods and ciphers that cannot run with the rest: No
        encryption too, while hiding for a public key."""
        is_research = options.is_research
        self.method.set_unavailable(
            service.unavailable_methods(
                options.carrier,
                self.carrier_path,
                is_research=is_research,
                settings=options.settings,
            )
        )
        self.cipher.set_unavailable(
            *self._secret.refused_ciphers(
                service.unavailable_ciphers(is_research=is_research),
                is_encrypted=options.is_encrypted,
            )
        )

    def _show_parameters(self, options: service.HideOptions) -> Changes:
        """Research mode's Parameters row, for the parameters hiding with ``options`` reads;
        the ones changed. Standard mode has none: listing LSB's or DCT's would load the
        extensions' cost functions."""
        if not options.is_research:
            return []

        groups = self._parameter_groups(options)
        self.parameters.show_settings(options.settings, groups)

        return changes(options.settings, groups)

    def _show_tokens(self, options: service.HideOptions, changed: Changes) -> None:
        choices = HideChoices(
            method=self.method.method().name,
            cipher=self.cipher.cipher().name,
            is_encrypted=options.is_encrypted,
            has_keyfile=options.keyfile is not None,
            is_research=options.is_research,
            changed=len(changed),
            is_format_changed=any(param.kind is Kind.FORMAT for param, _value in changed),
            output=self._destination.path,
            uses_key=self._secret.uses_key(is_encrypted=options.is_encrypted),
            is_hybrid=options.key_exchange is service.KeyExchange.POST_QUANTUM,
        )
        self._secret.show_key_exchange(options)
        self.option_control.show_tokens(hide_tokens(choices), hide_notes(choices))

    def _options_subtitle(self) -> str:
        return hide_options.sheet_subtitle(self.carrier_path, self._destination.path)

    def parameter_scope(self) -> ParameterScope:
        """The parameters hiding with the current choices reads, and their values."""
        options = self.options()
        groups = self._parameter_groups(options)

        return ParameterScope(options.method, options.cipher, groups, options.settings)

    def _parameter_groups(self, options: service.HideOptions) -> tuple[Group, ...]:
        """The parameter groups hiding with ``options`` reads, for this carrier: for a public
        key, none of the password's key derivation."""
        path = self.carrier_path
        is_precover = path is not None and service.compresses_carrier(path, options.method)
        cover = None if path is None else Cover.PRECOVER if is_precover else Cover.JPEG
        is_encrypted = options.is_encrypted
        uses_key = self._secret.uses_key(is_encrypted=is_encrypted)

        return registry.groups_for(
            options.method, is_encrypted=is_encrypted, cover=cover, has_password=not uses_key
        )

    def _show_capacity(
        self,
        options: service.HideOptions,
        payload: tuple[str, int] | None,
        *,
        is_compressing: bool,
    ) -> service.Estimate | None:
        """Show the room the payload takes; its estimate if the carrier and payload are set
        and the carrier is not being compressed."""
        name, size = payload or ("", 0)

        if self.carrier_path is None or is_compressing:
            sealed = ciphers.get(options.cipher).sealed_size(size) if size else 0
            self.capacity.show_estimate(sealed, None)

            return None

        # With the key card chosen the recipient frame counts before the key is in, so the
        # payload doesn't turn too big when it arrives.
        uses_key = self._secret.uses_key(is_encrypted=options.is_encrypted)
        exchange = service.KeyExchange.CLASSICAL if uses_key else None

        try:
            estimate = self._carrier.estimate(self.carrier_path, name, size, options, exchange)
        except (CipherStitchError, OSError):
            self.capacity.show_estimate(size, None)

            return None

        resolved = options.key_exchange  # its post-quantum part is striped on the bar
        self.capacity.show_estimate(
            estimate.required if size else 0,
            estimate.available,
            is_conspicuous=bool(size) and service.is_conspicuous(estimate),
            limit=estimate.limit,
            advised=estimate.advised,
            post_quantum=0 if resolved is None else resolved.kem_size,
        )

        return estimate if size else None

    def _show_advice(
        self, options: service.HideOptions, estimate: service.Estimate | None, *, can_hide: bool
    ) -> None:
        """Under the meter: a payload too large, then what makes it easier to detect, while
        the options can run. Over Standard's limit, which is the advised size, the limit's
        advice replaces the size's."""
        excess = 0 if estimate is None else estimate.excess
        limit = None if estimate is None or options.is_research else estimate.limit
        over: Sequence[str] = ()

        if excess and limit is not None:
            over = (too_big(self._kind, limit),)
        elif excess:
            over = (too_large(excess),)

        weighed = None if over and limit is not None else estimate
        risks = self._detection_risks(options, weighed) if can_hide else ()
        messages = (*over, *risks)
        self.advice.set_messages(messages)
        self.advice.setVisible(bool(messages))

    def _detection_risks(
        self, options: service.HideOptions, estimate: service.Estimate | None
    ) -> tuple[str, ...]:
        try:
            return service.detection_risks(options, self.carrier_path, estimate)
        except (CipherStitchError, OSError):
            return ()  # the carrier has become unreadable; hiding reports why

    # — dialogs —

    def _choose_carrier(self) -> None:
        patterns = " ".join(f"*{suffix}" for suffix in self.carrier_suffixes())
        chosen = open_file_name(self, "Choose carrier", "", f"Carrier files ({patterns})")

        if chosen:
            self.set_carrier_file(Path(chosen))

    def _choose_payload(self) -> None:
        chosen = open_file_name(self, "Choose file to hide")

        if chosen:
            self.set_payload_file(Path(chosen))

    def _choose_output(self) -> None:
        if self._destination.choose():
            self._refresh()

    # — run —

    def _on_action(self) -> None:
        self._refresh()  # a file deleted since it was chosen: the footer says so
        carrier_path, output = self.carrier_path, self._destination.path

        if not self.footer.primary.isEnabled() or carrier_path is None or output is None:
            return

        options = self.options()
        text = self.text.toPlainText() if self._is_text else None
        payload_path = self.payload_path

        def job(report: service.ProgressCallback) -> Path:
            if text is not None:
                hidden = HiddenFile(TEXT_PAYLOAD_NAME, text.encode("utf-8"))
            elif payload_path is not None:
                hidden = HiddenFile(payload_path.name, payload_path.read_bytes())
            else:
                raise CipherStitchError("Choose a file to hide")

            service.hide(carrier_path, hidden, output, options, report)

            return output

        self.close_options()
        self._run(job)

    def _finish(self) -> None:
        super()._finish()
        # The form ignores changes while working, such as switching Research mode
        self._refresh()

    def _on_succeeded(self, result: object) -> None:
        if not isinstance(result, Path):
            return

        self._last_output = result
        self._destination.after_saving(result)
        self._refresh()  # the Save as token names the next file
        self._show_status(hide_status(replace(self._state, saved=result.name)))

    def _on_failed(self, error: Exception) -> None:
        self.footer.set_status("error", error_message(error))

    def _show_output(self) -> None:
        if self._last_output is not None:
            show_in_folder(self._last_output)
