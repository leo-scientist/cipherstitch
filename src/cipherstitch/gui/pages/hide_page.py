"""Hide page: carrier, method, payload, encryption, password, Research parameters and
destination."""

from pathlib import Path

from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QWidget,
)

from cipherstitch import catalog, ciphers, service, standard
from cipherstitch.catalog import CarrierKind, CipherId
from cipherstitch.errors import CipherStitchError
from cipherstitch.gui import theme
from cipherstitch.gui.file_dialogs import open_file_name
from cipherstitch.gui.pages.base import (
    OperationPage,
    error_message,
    show_in_folder,
    unreadable_file,
)
from cipherstitch.gui.pages.hide_carrier import HideCarrier
from cipherstitch.gui.pages.hide_output import HideOutput
from cipherstitch.gui.widgets.capacity import CapacityMeter
from cipherstitch.gui.widgets.cipher_picker import CipherField
from cipherstitch.gui.widgets.common import (
    CARRIER_ICONS,
    column,
    display_path,
    icon_button,
    icon_label,
    label,
    row,
)
from cipherstitch.gui.widgets.file_chip import FileChip
from cipherstitch.gui.widgets.keyfile import KeyfileField
from cipherstitch.gui.widgets.method_picker import MethodField
from cipherstitch.gui.widgets.parameter_editor import ParameterScope
from cipherstitch.gui.widgets.parameters import ParametersRow
from cipherstitch.gui.widgets.password import PasswordField
from cipherstitch.gui.widgets.segmented import SegmentedControl
from cipherstitch.gui.widgets.warning_list import WarningList
from cipherstitch.params import registry
from cipherstitch.params.model import Cover, Group
from cipherstitch.params.settings import STANDARD as STANDARD_SETTINGS
from cipherstitch.params.settings import Settings
from cipherstitch.payload import HiddenFile
from cipherstitch.sizes import format_size

TEXT_PAYLOAD_NAME = "message.txt"
_PAYLOAD_FILE = "file"
_PAYLOAD_TEXT = "text"
_TEXT_MIN_HEIGHT = 90


class HidePage(OperationPage):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__("Hide payload", "lock-key", parent)
        self.payload_path: Path | None = None
        self._last_output: Path | None = None
        self._is_research = False
        self._settings: Settings = STANDARD_SETTINGS  # Research's, kept while in Standard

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
        self.carrier_kind = SegmentedControl(
            [(c.kind, c.label, CARRIER_ICONS[c.kind]) for c in catalog.CARRIERS]
        )
        self.carrier_chip = FileChip()
        self.form.add_row("Carrier", column(self.carrier_kind, self.carrier_chip, spacing=8))

        self.method = MethodField(catalog.CARRIERS[0].methods)
        self.form.add_row("Method", self.method)

        self.payload_kind = SegmentedControl(
            [(_PAYLOAD_FILE, "File", "file"), (_PAYLOAD_TEXT, "Text", "chat-text")]
        )
        self.payload_chip = FileChip(compact=True)
        self.text = QPlainTextEdit(placeholderText="Type or paste the message to hide…")
        self.text.setMinimumHeight(_TEXT_MIN_HEIGHT)
        self.capacity = CapacityMeter()
        payload = column(
            row(self.payload_kind, self.payload_chip), self.text, self.capacity, spacing=8
        )
        self.form.add_row("Payload", payload)

        self.detection = WarningList()
        self.detection_label = self.form.add_row("Detection", self.detection)

        self.cipher = CipherField()
        self.form.add_row("Encryption", self.cipher)

        self.password = PasswordField()
        self.password_label = self.form.add_row("Password", self.password)
        self.keyfile = KeyfileField(can_create=True)
        self.keyfile_label = self.form.add_row("Keyfile", self.keyfile)
        self.no_encryption_warning = row(
            icon_label("warning-circle", theme.ACCENT_300, 15),
            label("Without encryption anyone who finds the payload can read it.", "warning"),
        )
        self.warning_label = self.form.add_row("", self.no_encryption_warning)

        self.parameters = ParametersRow()
        self.parameters_label = self.form.add_row("Parameters", self.parameters)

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
        self.form.add_row("Save to", save_row)

    def _connect(self) -> None:
        self.carrier_kind.changed.connect(lambda kind: self._on_carrier_kind(CarrierKind(kind)))
        self.carrier_chip.change_requested.connect(self._choose_carrier)
        self.method.method_changed.connect(self._on_method)
        self.payload_kind.changed.connect(self._on_payload_kind)
        self.payload_chip.change_requested.connect(self._choose_payload)
        self.text.textChanged.connect(self._refresh)
        self.cipher.cipher_changed.connect(self._refresh)
        self.password.line_edit.textChanged.connect(self._refresh)
        self.password.repeat_edit.textChanged.connect(self._refresh)
        self.keyfile.changed.connect(self._refresh)
        self.password.line_edit.returnPressed.connect(self.trigger_action)
        self.password.repeat_edit.returnPressed.connect(self.trigger_action)
        self.footer.show_in_folder_requested.connect(self._show_output)
        self.parameters.profile_loaded.connect(lambda loaded: self.set_settings(loaded.settings))
        self.parameters.cleared.connect(lambda: self.set_settings(STANDARD_SETTINGS))
        self.output_format.activated.connect(self._destination.on_format)
        self._on_payload_kind(_PAYLOAD_FILE)

    # — public: used by drag and drop —

    def set_carrier_file(self, path: Path) -> bool:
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

        self.carrier_kind.set_value(carrier.kind)
        self._use_carrier_file(path)

        return True

    def set_payload_file(self, path: Path) -> None:
        self.payload_kind.set_value(_PAYLOAD_FILE)
        self.payload_path = path
        self._refresh()

    def carrier_icon(self) -> str:
        return CARRIER_ICONS[CarrierKind(self.carrier_kind.value())]

    # — public: Research mode —

    def set_research(self, is_research: bool) -> None:
        """Offer what the mode does. Switching to Standard moves every choice it does not
        offer to the first one it does: Image, the first method that can run, the default
        cipher. Switching to Research keeps every choice."""
        self._is_research = is_research
        self._require_password_strength()
        carriers = service.mode_carriers(is_research=is_research)

        if CarrierKind(self.carrier_kind.value()) not in carriers:
            self.carrier_kind.set_value(CarrierKind.IMAGE)

        self.carrier_kind.set_shown(carriers)
        self._forget_other_carrier()
        offered = service.mode_ciphers(is_research=is_research)

        if self.cipher.cipher().id not in offered:
            self.cipher.set_cipher(catalog.DEFAULT_CIPHER)

        self.cipher.set_ciphers([catalog.cipher(cipher) for cipher in offered])
        self._show_mode_methods(CarrierKind(self.carrier_kind.value()), self.carrier_path)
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
        message = standard.weak_password(minimum, is_research=options.is_research)
        reason = standard.password_minimum(minimum, is_research=options.is_research)
        self.password.set_min_strength(
            minimum, message, reason, warns_when_empty=not options.is_research
        )
        self.password.set_kdf_name(service.kdf_name(options.mode_settings))

    # — state —

    @property
    def carrier_path(self) -> Path | None:
        return self._carrier.path

    def options(self) -> service.HideOptions:
        is_encrypted = self.cipher.cipher().id != CipherId.NONE
        password = self.password.text() if is_encrypted else None

        return service.HideOptions(
            carrier=CarrierKind(self.carrier_kind.value()),
            method=self.method.method().id,
            cipher=self.cipher.cipher().id,
            password=password or None,
            is_research=self._is_research,
            settings=self._settings,
            keyfile=self.keyfile.path() if is_encrypted else None,
        )

    def _payload(self) -> tuple[str, int] | None:
        if self.payload_kind.value() == _PAYLOAD_TEXT:
            size = len(self.text.toPlainText().encode("utf-8"))

            return (TEXT_PAYLOAD_NAME, size) if size else None

        if self.payload_path is None or not self.payload_path.is_file():
            return None

        return self.payload_path.name, self.payload_path.stat().st_size

    def _on_carrier_kind(self, kind: CarrierKind) -> None:
        self._forget_other_carrier()
        self._show_mode_methods(kind, self.carrier_path)
        self._set_carrier(self.carrier_path)

    def _forget_other_carrier(self) -> None:
        """Forget a carrier file that the mode doesn't take as the shown carrier type: one of
        another type, or in Standard mode one whose suffix only an extension takes."""
        if self.carrier_path is None:
            return

        carrier = service.carrier_for_path(self.carrier_path, is_research=self._is_research)

        if carrier is None or carrier.kind != self.carrier_kind.value():
            self._carrier.path = None

    def _use_carrier_file(self, path: Path) -> None:
        """A newly chosen carrier file: a method that can run on it, and the output in its
        own format again (if the method can write it)."""
        self._destination.chosen_format = None
        self._show_mode_methods(CarrierKind(self.carrier_kind.value()), path)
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

    def _on_payload_kind(self, kind: str) -> None:
        self.payload_chip.setVisible(kind == _PAYLOAD_FILE)
        self.text.setVisible(kind == _PAYLOAD_TEXT)
        self._refresh()

    def _set_carrier(self, path: Path | None) -> None:
        error = self._carrier.set_path(path)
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

        self.footer.clear_status()
        options = self.options()
        self._show_encryption_rows(is_encrypted=options.is_encrypted)
        self._show_unavailable_options(options)
        self._show_parameters(options)

        payload = self._payload()
        self._show_payload(payload)
        is_compressing = self._carrier.is_compressing(self.carrier_path)
        estimate = self._show_capacity(options, payload, is_compressing=is_compressing)
        excess = estimate.excess if estimate is not None else 0

        payload_path = self.payload_path if self.payload_kind.value() == _PAYLOAD_FILE else None
        reason = (
            unreadable_file(payload_path)  # gone since it was chosen
            or unreadable_file(options.keyfile)
            or service.unavailable_reason(options, self.carrier_path)
            or self._carrier.unusable_reason(self.carrier_path, options.method)
        )
        self._show_detection_risks(options, estimate, can_hide=reason is None)
        warning = self._warning(reason, estimate, is_encrypted=options.is_encrypted)

        if is_compressing and self.carrier_path is not None:
            name = self.carrier_path.name
            # Starts it for a version written since
            self._carrier.show_compressing(self.carrier_path)
            self.footer.show_busy(f"Compressing {name} to JPEG to measure its capacity…")
        elif warning:
            self.footer.set_status("warning", warning)

        is_possible = reason is None and not excess and not is_compressing
        self.footer.primary.setEnabled(is_possible and self._is_ready(options, payload))

    def _show_encryption_rows(self, *, is_encrypted: bool) -> None:
        """The password rows with encryption, the warning row without it."""
        password_row: tuple[QWidget, ...] = (
            self.password_label,
            self.password,
            self.keyfile_label,
            self.keyfile,
        )
        warning_row: tuple[QWidget, ...] = (self.warning_label, self.no_encryption_warning)

        for widget in password_row:
            widget.setVisible(is_encrypted)

        for widget in warning_row:
            widget.setVisible(not is_encrypted)

    def _show_unavailable_options(self, options: service.HideOptions) -> None:
        """Grey out the offered methods and ciphers that cannot run with the rest."""
        is_research = options.is_research
        self.method.set_unavailable(
            service.unavailable_methods(
                options.carrier,
                self.carrier_path,
                is_research=is_research,
                settings=options.settings,
            )
        )
        self.cipher.set_unavailable(service.unavailable_ciphers(is_research=is_research))

    def _show_parameters(self, options: service.HideOptions) -> None:
        """Research mode's Parameters row, for the parameters hiding with ``options`` reads."""
        for widget in (self.parameters_label, self.parameters):
            widget.setVisible(options.is_research)

        if options.is_research:
            self.parameters.show_settings(options.settings, self._parameter_groups(options))

    def parameter_scope(self) -> ParameterScope:
        """The parameters hiding with the current choices reads, and their values."""
        options = self.options()
        groups = self._parameter_groups(options)

        return ParameterScope(options.method, options.cipher, groups, options.settings)

    def _parameter_groups(self, options: service.HideOptions) -> tuple[Group, ...]:
        """The parameter groups hiding with ``options`` reads, for this carrier."""
        path = self.carrier_path
        is_precover = path is not None and service.compresses_carrier(path, options.method)
        cover = None if path is None else Cover.PRECOVER if is_precover else Cover.JPEG

        return registry.groups_for(options.method, is_encrypted=options.is_encrypted, cover=cover)

    def _show_payload(self, payload: tuple[str, int] | None) -> None:
        if payload is None:
            self.payload_chip.set_file("file", "Drop a file here or click to choose", "")
        elif self.payload_kind.value() == _PAYLOAD_FILE:
            self.payload_chip.set_file("file", payload[0], format_size(payload[1]))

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
            self.capacity.show_estimate(sealed, None, is_encrypted=options.is_encrypted)

            return None

        try:
            estimate = self._carrier.estimate(self.carrier_path, name, size, options)
        except (CipherStitchError, OSError):
            self.capacity.show_estimate(size, None, is_encrypted=options.is_encrypted)

            return None

        self.capacity.show_estimate(
            estimate.required if size else 0,
            estimate.available,
            is_encrypted=options.is_encrypted,
            is_conspicuous=bool(size) and service.is_conspicuous(estimate),
            limit=estimate.limit,
            advised=estimate.advised,
        )

        return estimate if size else None

    def _show_detection_risks(
        self, options: service.HideOptions, estimate: service.Estimate | None, *, can_hide: bool
    ) -> None:
        """The Detection row, shown while the options can run and something is risky."""
        risks = self._detection_risks(options, estimate) if can_hide else ()
        self.detection.set_messages(risks)

        for widget in (self.detection_label, self.detection):
            widget.setVisible(bool(risks))

    def _detection_risks(
        self, options: service.HideOptions, estimate: service.Estimate | None
    ) -> tuple[str, ...]:
        try:
            return service.detection_risks(options, self.carrier_path, estimate)
        except (CipherStitchError, OSError):
            return ()  # the carrier has become unreadable; hiding reports why

    def _warning(
        self, reason: str | None, estimate: service.Estimate | None, *, is_encrypted: bool
    ) -> str | None:
        if reason:
            return reason

        if estimate is not None and estimate.excess:
            excess = format_size(estimate.excess)

            if not self._is_research:
                return standard.over_limit(excess, estimate.advised)

            return f"Payload is {excess} too large for this carrier"

        if is_encrypted and self.password.is_mismatched():
            return "Passwords do not match"

        return None

    def _is_ready(self, options: service.HideOptions, payload: tuple[str, int] | None) -> bool:
        """Every input is filled in, and the password is set and confirmed if needed."""
        has_files = (
            self.carrier_path is not None
            and payload is not None
            and self._destination.path is not None
        )
        has_password = not options.is_encrypted or (
            bool(options.password)
            and self.password.is_confirmed()
            and self.password.is_strong_enough()
        )

        return has_files and has_password

    # — dialogs —

    def _choose_carrier(self) -> None:
        carrier = catalog.carrier(CarrierKind(self.carrier_kind.value()))
        suffixes = service.carrier_suffixes(carrier.kind, is_research=self._is_research)
        patterns = " ".join(f"*{suffix}" for suffix in suffixes)
        chosen = open_file_name(self, "Choose carrier", "", f"{carrier.label} files ({patterns})")

        if chosen:
            self._use_carrier_file(Path(chosen))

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
        text = self.text.toPlainText() if self.payload_kind.value() == _PAYLOAD_TEXT else None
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
        self.footer.set_status("done", f"Saved to {display_path(result)}", can_show_in_folder=True)

    def _on_failed(self, error: Exception) -> None:
        self.footer.set_status("error", error_message(error))

    def _show_output(self) -> None:
        if self._last_output is not None:
            show_in_folder(self._last_output)
