"""The Hide page's carrier file: what its chip says, the compression of a precover on a
worker thread before the file can be described, and the methods known to fail on a version
of the file."""

import functools
from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import QObject

from cipherstitch import service
from cipherstitch.catalog import CarrierKind, MethodKey
from cipherstitch.errors import CipherStitchError, UnsupportedFormatError
from cipherstitch.gui.compressions import Compression, CompressionQueue, Version, version
from cipherstitch.gui.pages.base import print_cause, unreadable
from cipherstitch.gui.widgets.common import CARRIER_ICONS, format_name
from cipherstitch.gui.widgets.file_chip import FileChip
from cipherstitch.sizes import format_size

Unusable = tuple[Version, MethodKey, str]  # a method that failed on a carrier version, and why


class HideCarrier:
    """The carrier file shown in ``chip``, for the page's current ``options()``.
    ``on_compressed(path)`` shows the carrier again once its compression has ended."""

    def __init__(
        self,
        parent: QObject,
        chip: FileChip,
        options: Callable[[], service.HideOptions],
        on_compressed: Callable[[Path], None],
    ) -> None:
        self.path: Path | None = None
        self._chip = chip
        self._options = options
        self._show_again = on_compressed
        # A RAW, PNG or TIFF for DCT is compressed in the background first, and describing
        # and estimating it afterwards reuse the result.
        self.compressions = CompressionQueue(parent)
        self.compressions.done.connect(self._on_compressed)
        self.compressed: Compression | None = None
        # A method that cannot use a carrier version, and why: describing and estimating
        # would otherwise run the failing work (a compression, say) on every keystroke.
        self.unusable: Unusable | None = None

    def set_path(self, path: Path | None) -> str | None:
        """Show ``path`` as the carrier; the error message, and no carrier, if it cannot be
        read."""
        self.path = path
        error = self._show(path)

        if error is not None:
            self.path = None

        return error

    def _show(self, path: Path | None) -> str | None:
        """Show ``path`` in the chip; the error message if it cannot be read."""
        options = self._options()
        kind = options.carrier
        icon = CARRIER_ICONS[kind]

        if path is None:
            suffixes = service.carrier_suffixes(kind, is_research=options.is_research)
            names = dict.fromkeys(format_name(suffix) for suffix in suffixes)
            self._chip.set_file(icon, "No carrier selected", " · ".join(names))

            return None

        if self.is_compressing(path):
            self.show_compressing(path)

            return None

        # Straight to the default method, where describing falls back after a failure
        described = None if self.unusable_reason(path, options.method) else options.method

        try:
            details = service.describe_carrier(
                path, kind, described, options.mode_settings, is_research=options.is_research
            )
        except (CipherStitchError, OSError) as exc:
            print_cause(exc)
            self._chip.set_file(icon, path.name, "Unreadable file")

            return unreadable(path, exc)

        capacity = (
            f"holds up to {format_size(details.capacity)}"
            if details.capacity is not None
            else "capacity unknown"
        )
        self._chip.set_file(icon, path.name, f"{details.description} · {capacity}")

        return None

    def is_compressing(self, path: Path | None) -> bool:
        """Whether ``path`` must be compressed before it can be described: a RAW, or a PNG or
        TIFF for DCT, not yet compressed in this version at these settings."""
        if path is None or not service.compresses_carrier(path, self._options().method):
            return False

        compression = self._compression(path)

        return compression is not None and compression != self.compressed

    def _compression(self, path: Path) -> Compression | None:
        """The version of ``path`` and the settings it would be compressed at: each setting
        that changes the compression or the capacity is cached apart."""
        current = version(path)

        return None if current is None else (current, self._options().mode_settings)

    def show_compressing(self, path: Path) -> None:
        """Compress ``path`` on a worker thread unless that is under way, and say so."""
        kind = self._options().carrier
        self.compress(path, kind)
        self._chip.set_file(CARRIER_ICONS[kind], path.name, "Compressing to JPEG…")

    def compress(self, path: Path, kind: CarrierKind) -> None:
        """Compress ``path`` on a worker thread (seconds for a large RAW), then show it."""
        compression = self._compression(path)

        if compression is None:
            return

        options = self._options()

        def job(_report: service.ProgressCallback) -> None:
            service.describe_carrier(
                path, kind, options.method, options.mode_settings, is_research=options.is_research
            )
            service.estimate(path, "", 0, options)

        remember = functools.partial(self._remember_unusable, compression[0], options.method)
        self.compressions.request(compression, job, remember)

    def _on_compressed(self, compression: Compression) -> None:
        compressed = compression[0]
        path = compressed[0]

        if path != self.path:
            return  # another carrier was chosen meanwhile

        # Also after a failure: describing the carrier again reports why. A version written
        # meanwhile gets compressed in turn, and so do other settings.
        if version(path) == compressed:
            self.compressed = compression

        self._show_again(path)

    def estimate(
        self, path: Path, name: str, size: int, options: service.HideOptions
    ) -> service.Estimate:
        """The service's estimate, or the error of a method that cannot use this version of
        the carrier, raised again without running the failing work again."""
        reason = self.unusable_reason(path, options.method)

        if reason is not None:
            raise UnsupportedFormatError(reason)

        try:
            return service.estimate(path, name, size, options)
        except UnsupportedFormatError as exc:
            self._remember_unusable(version(path), options.method, exc)

            raise

    def _remember_unusable(
        self, version: Version | None, method: MethodKey, error: Exception
    ) -> None:
        """Remember that ``method`` cannot use this carrier version. Other errors may not
        last (a file being written) or depend on more than the method."""
        if version is not None and isinstance(error, UnsupportedFormatError):
            self.unusable = (version, method, str(error))

    def unusable_reason(self, path: Path | None, method: MethodKey) -> str | None:
        """Why ``method`` cannot use this version of ``path``, if it failed to."""
        if path is None or self.unusable is None:
            return None

        unusable, unusable_method, reason = self.unusable

        return reason if (unusable, unusable_method) == (version(path), method) else None
