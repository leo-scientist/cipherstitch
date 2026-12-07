"""The Keys sheet's work: a new key pair saved where the user chooses, or the public key got
back from a private key file. Both derive a key with Argon2id, so both run on the worker
(``worker.BackgroundTask``), never on the UI thread; the sheet shows that it's busy and can't
close meanwhile. A window closed during a job waits for it, as for the pages' jobs: a private
key being written is finished, never left half-written (``files.write_new``)."""

import os
from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import QObject, Signal
from PySide6.QtWidgets import QWidget

from cipherstitch import service, service_types
from cipherstitch.catalog import CarrierKind
from cipherstitch.errors import CipherStitchError, UnlockError
from cipherstitch.gui.file_dialogs import save_file_name
from cipherstitch.gui.messages import cant_read, sentence
from cipherstitch.gui.pages.base import error_message, show_in_folder
from cipherstitch.gui.pages.reveal_status import COULDNT_UNLOCK
from cipherstitch.gui.widgets.common import free_path, media_folder
from cipherstitch.gui.widgets.key_card import already_exists, chosen_path, save_problem
from cipherstitch.gui.widgets.key_sheet import KeySheet
from cipherstitch.gui.widgets.private_key import PRIVATE_KEY_SUFFIX
from cipherstitch.gui.worker import BackgroundTask
from cipherstitch.params.settings import STANDARD as STANDARD_SETTINGS
from cipherstitch.params.settings import Settings

SAVE_CAPTION = "Save your private key"
SUGGESTED_NAME = "my-key"  # in the Documents folder, with the next free number if it's taken
CREATING_STEP = "Creating the private key"
UNLOCKING_STEP = "Unlocking the private key"
_FILTER = f"Private keys (*{PRIVATE_KEY_SUFFIX})"


class _PassphraseJob:
    """``use(passphrase)`` on the worker. It lets go of the passphrase as it starts, so a task
    the window waits for holds no secret, and its first report makes a cancel that comes
    before it write nothing."""

    def __init__(self, step: str, use: Callable[[str], service.PublicKey], passphrase: str) -> None:
        self._step = step
        self._use = use
        self._passphrase = passphrase

    def __call__(self, report: service.ProgressCallback) -> service.PublicKey:
        report(0, 1, self._step)
        passphrase, self._passphrase = self._passphrase, ""

        return self._use(passphrase)


class KeysControl(QObject):
    """Owns the Keys sheet (a child of ``parent``, the window's root) and its one job at a
    time. Emits ``sheet_shown(True)`` before the sheet opens and ``sheet_shown(False)`` once it
    has closed, for the window to cover itself meanwhile, and ``idle`` when a job has ended."""

    sheet_shown = Signal(bool)
    idle = Signal()

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.sheet = KeySheet(parent)
        self._task: BackgroundTask | None = None
        self._is_research = False
        self._settings: Settings = STANDARD_SETTINGS
        self._created: Path | None = None  # the private key file just made, for Show in Finder
        self.sheet.create_requested.connect(self._create)
        self.sheet.unlock_requested.connect(self._unlock)
        self.sheet.show_requested.connect(self._show_created)
        self.sheet.closed.connect(lambda _result: self.sheet_shown.emit(False))

    def open_new(self, opener: QWidget | None, *, is_research: bool, settings: Settings) -> None:
        """The new key pair's form: the private key's passphrase follows the mode's password
        minimum (Research's from ``settings``), as the service checks it."""
        self._is_research = is_research
        self._settings = settings
        self._created = None
        minimum = service_types.min_password_strength(is_research, settings)
        self.sheet_shown.emit(True)
        self.sheet.open_new(opener, minimum, is_research=is_research)

    def open_get_back(self, opener: QWidget | None) -> None:
        self._created = None
        self.sheet_shown.emit(True)
        self.sheet.open_get_back(opener)

    def has_tasks(self) -> bool:
        return self._task is not None

    def cancel_tasks(self) -> None:
        """Drop the running job's outcome: the window is closing. A key derivation doesn't
        stop half-way, so a key being created is still saved, whole."""
        if self._task is not None:
            self._task.cancel()

    def forget(self) -> None:
        """Forget what the sheet holds: the window is closing."""
        self.sheet.forget()

    def _create(self) -> None:
        """Ask where to save the private key, then make the pair on the worker. A path that's
        taken keeps the form, with the reason: *Create…* asks again."""
        documents = media_folder(CarrierKind.DOCUMENT)
        suggested = free_path(documents, SUGGESTED_NAME, PRIVATE_KEY_SUFFIX)
        chosen, _ = save_file_name(self.sheet, SAVE_CAPTION, str(suggested), _FILTER, _FILTER)

        if not chosen:
            return

        path = chosen_path(chosen, PRIVATE_KEY_SUFFIX)

        # Refused before the key is derived, a link to nothing too: the service never replaces
        # a file or follows a link, but would say so only after Argon2id has run.
        if os.path.lexists(path):
            self.sheet.show_problem(already_exists(path))

            return

        is_research, settings = self._is_research, self._settings

        def create(passphrase: str) -> service.PublicKey:
            key = service.new_private_key(
                path,
                passphrase,
                is_research=is_research,
                settings=settings,
                kind=service.KeyKind.CLASSICAL,
            )

            return key.public_key()  # the private key itself never leaves the worker

        job = _PassphraseJob(CREATING_STEP, create, self.sheet.passphrase.text())
        self._run(job, lambda key: self._on_created(key, path), lambda e: self._on_failed(e, path))

    def _unlock(self) -> None:
        path = self.sheet.private_key.path()

        if path is None:
            return

        def unlock(passphrase: str) -> service.PublicKey:
            return service.unlock_private_key(path, passphrase).public_key()

        job = _PassphraseJob(UNLOCKING_STEP, unlock, self.sheet.private_key.passphrase.text())
        self._run(
            job,
            lambda key: self._on_unlocked(key, path),
            lambda error: self._on_unlock_failed(error, path),
        )

    def _run(
        self,
        job: _PassphraseJob,
        succeeded: Callable[[service.PublicKey], None],
        failed: Callable[[Exception], None],
    ) -> None:
        task = BackgroundTask(job)
        task.signals.succeeded.connect(succeeded)
        task.signals.failed.connect(failed)
        task.signals.finished.connect(self._release)
        self._task = task
        self.sheet.show_problem(None)
        self.sheet.set_busy(True)
        task.start()

    def _release(self) -> None:
        self._task = None
        self.idle.emit()

    def _on_created(self, key: service.PublicKey, path: Path) -> None:
        self.sheet.set_busy(False)
        self._created = path
        self.sheet.show_created(key, path)

    def _on_failed(self, error: Exception, path: Path) -> None:
        """A passphrase the service refused (the mode's minimum, as the form checks it too),
        a file made at the path meanwhile, or a folder that can't be written."""
        self.sheet.set_busy(False)

        if isinstance(error, CipherStitchError | OSError):
            self.sheet.show_problem(save_problem(path, error))
        else:
            self.sheet.show_problem(sentence(error_message(error)))

    def _on_unlocked(self, key: service.PublicKey, path: Path) -> None:
        self.sheet.set_busy(False)
        self.sheet.show_got_back(key, path)

    def _on_unlock_failed(self, error: Exception, path: Path) -> None:
        """A wrong passphrase and a file of the right size that isn't a key read the same, as
        on the Reveal page; it stays, to be fixed."""
        self.sheet.set_busy(False)

        if isinstance(error, UnlockError):
            self.sheet.show_problem(COULDNT_UNLOCK.format(name=path.name), is_wrong_passphrase=True)
        elif isinstance(error, OSError):  # gone since it was chosen
            self.sheet.show_problem(cant_read(path, error))
        else:
            self.sheet.show_problem(sentence(error_message(error)))

    def _show_created(self) -> None:
        if self._created is not None:
            show_in_folder(self._created)
