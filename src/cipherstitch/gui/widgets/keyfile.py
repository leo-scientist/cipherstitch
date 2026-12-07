"""The optional keyfile: choose one, make a new one, or use none (docs/security.md#keyfiles)."""

from pathlib import Path

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QHBoxLayout, QVBoxLayout, QWidget

from cipherstitch import service
from cipherstitch.errors import CipherStitchError
from cipherstitch.gui.file_dialogs import open_file_name, save_file_name
from cipherstitch.gui.widgets.common import icon_button, plain_label
from cipherstitch.gui.widgets.file_chip import FileChip
from cipherstitch.sizes import format_size

NO_KEYFILE = "No keyfile"
OPTIONAL = "Optional"
NEW_KEYFILE = "New keyfile…"
NEW_KEYFILE_NAME = "keyfile.bin"


class KeyfileField(QWidget):
    """A compact chip that chooses the keyfile, *New keyfile…* (when hiding) and a button that
    drops it. A file that can't be a keyfile is refused as it is chosen, and a line under the
    chip says why (``problem_shown``): wrapped, so that a long name never widens the form."""

    changed = Signal()
    problem_shown = Signal()

    def __init__(self, *, can_create: bool, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._path: Path | None = None
        self.chip = FileChip(compact=True)
        self.chip.change_requested.connect(self._choose)
        self.clear_button = icon_button("x-circle", lambda: self._use(None), "Use no keyfile")
        self.problem = plain_label(role="warning", wrap=True)  # names the file

        chip_row = QHBoxLayout()
        chip_row.setSpacing(8)
        chip_row.addWidget(self.chip, 1)

        if can_create:
            chip_row.addWidget(icon_button("plus", self._create, NEW_KEYFILE))

        chip_row.addWidget(self.clear_button)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        layout.addLayout(chip_row)
        layout.addWidget(self.problem)
        self._use(None)

    def path(self) -> Path | None:
        return self._path

    def _choose(self) -> None:
        chosen = open_file_name(self, "Choose keyfile")

        if not chosen:
            return

        path = Path(chosen)

        try:
            service.check_keyfile(path)
        except (CipherStitchError, OSError) as exc:
            self._use(None, _problem(exc, path, "read"))

            return

        self._use(path)

    def _create(self) -> None:
        chosen, _ = save_file_name(self, NEW_KEYFILE, NEW_KEYFILE_NAME, "", "")

        if not chosen:
            return

        path = Path(chosen)

        try:
            service.new_keyfile(path)
        except (CipherStitchError, OSError) as exc:
            self._use(None, _problem(exc, path, "write"))

            return

        self._use(path)

    def _use(self, path: Path | None, problem: str | None = None) -> None:
        self._path = path

        if path is None:
            self.chip.set_file("key", NO_KEYFILE, OPTIONAL)
        else:
            self.chip.set_file("key", path.name, _size(path))

        self.problem.setText(problem or "")
        self.problem.setVisible(problem is not None)
        self.clear_button.setVisible(path is not None)
        self.changed.emit()

        if problem is not None:
            self.problem_shown.emit()


def _size(path: Path) -> str:
    try:
        return format_size(path.stat().st_size)
    except OSError:
        return ""  # gone already: the page says so


def _problem(error: Exception, path: Path, action: str) -> str:
    if isinstance(error, OSError):
        return f"Can't {action} {path.name}: {error.strerror or type(error).__name__}"

    return str(error)
