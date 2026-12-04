"""The Hide page's destination: the output path suggested for the carrier, the output format
picker and the save dialog."""

from collections.abc import Callable
from pathlib import Path

from PySide6.QtWidgets import QComboBox, QLineEdit, QWidget

from cipherstitch import service
from cipherstitch.gui.file_dialogs import save_file_name
from cipherstitch.gui.widgets.common import (
    OutputFormats,
    display_path,
    format_name,
    free_path,
    media_folder,
    output_formats,
    show_formats,
    usual_suffix,
)


class HideOutput:
    """Where hiding saves, shown in ``line`` and ``formats``, for the carrier
    ``carrier_path()`` and the page's current ``options()``. ``parent`` holds the save
    dialog."""

    def __init__(
        self,
        parent: QWidget,
        line: QLineEdit,
        formats: QComboBox,
        options: Callable[[], service.HideOptions],
        carrier_path: Callable[[], Path | None],
    ) -> None:
        self.path: Path | None = None
        self.custom: Path | None = None  # picked in the save dialog
        self.chosen_format: str | None = None  # an output format picked by hand
        self._parent = parent
        self._line = line
        self._formats = formats
        self._options = options
        self._carrier_path = carrier_path

    def _suffixes(self) -> tuple[str, ...]:
        options = self._options()

        return service.output_suffixes(
            options.method, self._carrier_path(), is_research=options.is_research
        )

    def _format(self, formats: OutputFormats) -> str:
        """The format picked by hand, else the carrier's own, else the method's first."""
        carrier = self._carrier_path()
        own = None if carrier is None else usual_suffix(carrier.suffix.lower())

        return next((f for f in (self.chosen_format, own) if f in formats), next(iter(formats)))

    def suggest(self) -> None:
        """Default destination: the cover's name, made free (``photo-2.png``), in the user's
        media folder and the output format (FLAC in, FLAC out), and none without a cover. The
        tool's name would mark the file. A custom destination only gets its suffix corrected,
        and moves on to a free name after each hide (:meth:`after_saving`). The format picker
        follows."""
        formats = output_formats(self._suffixes())
        chosen = self._format(formats)
        suffixes = formats[chosen]
        carrier = self._carrier_path()
        current = None if self.path is None else self.path.suffix.lower()
        own = None if carrier is None else carrier.suffix.lower()
        suffix = next((s for s in (current, own) if s in suffixes), suffixes[0])  # .tif or .tiff
        show_formats(self._formats, formats, chosen)

        if self.custom is not None:
            if self.path is not None and current != suffix:
                self.set_path(free_path(self.path.parent, self.path.stem, suffix))

            return

        if carrier is None:
            self.path = None
            self._line.clear()

            return

        kind = self._options().carrier
        self.set_path(free_path(media_folder(kind), carrier.stem, suffix))

    def on_format(self, index: int) -> None:
        self.chosen_format = self._formats.itemData(index)
        self.suggest()

    def set_path(self, path: Path) -> None:
        self.path = path
        self._line.setText(display_path(path))

    def choose(self) -> bool:
        """Whether a destination was chosen in the save dialog. One filter per format. A file
        name in another format, or in none, takes the format of the filter picked in the
        dialog."""
        formats = output_formats(self._suffixes())
        filters = {
            usual: f"{format_name(usual)} ({' '.join(f'*{suffix}' for suffix in suffixes)})"
            for usual, suffixes in formats.items()
        }
        current = self._format(formats)
        chosen, chosen_filter = save_file_name(
            self._parent,
            "Save as",
            str(self.path or ""),
            ";;".join(filters.values()),
            filters[current],
        )

        if not chosen:
            return False

        path = Path(chosen)
        typed = usual_suffix(path.suffix.lower())
        picked = next((usual for usual, name in filters.items() if name == chosen_filter), current)
        self.chosen_format = typed if typed in formats else picked
        self.custom = path
        self.set_path(path)
        self.suggest()

        return True

    def after_saving(self, saved: Path) -> None:
        """The next destination after hiding to ``saved``."""
        if self.custom is not None:
            # The save dialog asked before replacing that file, a second hide wouldn't ask.
            self.set_path(free_path(saved.parent, self.custom.stem, saved.suffix))

        self.suggest()
