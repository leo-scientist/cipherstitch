"""The Reveal page's second step, *Unlock with*: the password the sender gave you, or your
private key for files hidden for you. A reveal uses one or the other, never both: the
service takes both, as the command line's ``-e -k`` does, but the cards decide here. With
Research's No encryption nothing is unlocked, so the cards hide.

A private key file is unlocked on the worker, as the reveal's first step (``KeyReveal``),
and the page keeps the unlocked key so that later reveals don't ask again."""

import functools
from collections.abc import Callable, Sequence

from PySide6.QtGui import QStandardItemModel
from PySide6.QtWidgets import QComboBox, QPushButton

from cipherstitch import catalog, service
from cipherstitch.catalog import CipherId, CipherKey
from cipherstitch.errors import OperationCancelledError
from cipherstitch.gui.pages.base import STEP_BODY_SPACING
from cipherstitch.gui.widgets.choice_cards import Choice, ChoiceCards
from cipherstitch.gui.widgets.common import column
from cipherstitch.gui.widgets.error_block import ErrorBlock
from cipherstitch.gui.widgets.password import PasswordEdit
from cipherstitch.gui.widgets.private_key import PRIVATE_KEY_SUFFIX, PrivateKeyField
from cipherstitch.gui.widgets.steps import StepHeader
from cipherstitch.gui.worker import Job

GIVEN = "password"  # the one the sender gave you
MINE = "key"  # my private key
CHOICES = (
    Choice(GIVEN, "password", "Password", "The one the sender gave you"),
    Choice(MINE, "keyhole", "My private key", "For files hidden for you"),
)
MAKE_KEY_PAIR = "Make a key pair…"  # in the empty private key chip
NOT_WITH_A_KEY = "not with a private key"  # after No encryption in the Encryption combo
KEY_EXCHANGES = {  # the result card's
    service.KeyExchange.CLASSICAL: "classical key exchange",
    service.KeyExchange.POST_QUANTUM: "hybrid post-quantum",
}

RevealWithKey = Callable[[service.PrivateKey, service.ProgressCallback], service.RevealResult]


class KeyReveal:
    """A reveal that unlocks the private key file first, then reveals with the key, both on
    the worker: ``service.reveal`` would unlock a ``PrivateKeyFile`` itself, but the page
    couldn't keep the key. Its first step is the service's own "Unlocking the private key".

    ``key`` holds the key once it has unlocked, whether the reveal then finds anything or
    not. The worker sets it before the task's outcome is emitted, and the page reads it
    after that, on the UI thread. The job lets go of the passphrase as it starts unlocking,
    and of the key when it is cancelled: the page keeps a cancelled task alive until it
    ends, and it must hold no secret meanwhile."""

    def __init__(
        self, key_file: service.PrivateKeyFile, labels: Sequence[str], reveal: RevealWithKey
    ) -> None:
        self.path = key_file.path
        self._key_file: service.PrivateKeyFile | None = key_file
        self._labels = tuple(labels)
        self._reveal = reveal
        self.key: service.PrivateKey | None = None

    def __call__(self, report: service.ProgressCallback) -> service.RevealResult:
        key = self._unlock(report)
        self.key = key
        count = len(self._labels)

        try:
            return self._reveal(key, lambda index, _count, text: report(index + 1, count, text))
        except OperationCancelledError:
            self.key = None  # abandoned: nobody takes it
            raise

    def _unlock(self, report: service.ProgressCallback) -> service.PrivateKey:
        """The key in the file; the passphrase goes with this call's frame."""
        key_file, self._key_file = self._key_file, None

        if key_file is None:
            raise RuntimeError("A key reveal runs once")

        report(0, len(self._labels), self._labels[0])

        return service.unlock_private_key(key_file.path, key_file.passphrase)


class RevealSecret:
    """Step 2's widgets, which the page lays out (``widget``) and reads: the choice
    (``unlock``), the password, the private key and the error block under them. The password
    stays while the key shows, and the key file while the password shows, until the window
    closes; an unlocked key is locked again by a switch to the password."""

    def __init__(self) -> None:
        self.step = StepHeader(2, "Unlock with")
        self.unlock = ChoiceCards(CHOICES)
        self.password = PasswordEdit("")
        self.private_key = PrivateKeyField()
        self.make_key_pair = QPushButton(MAKE_KEY_PAIR)  # opens the Keys sheet
        self.make_key_pair.setProperty("variant", "link")
        self.private_key.empty_actions.insertWidget(0, self.make_key_pair)
        self.error = ErrorBlock()
        self.widget = column(
            self.step,
            self.unlock,
            self.password,
            self.private_key,
            self.error,
            spacing=STEP_BODY_SPACING,
        )

    def uses_key(self, *, is_encrypted: bool) -> bool:
        """Whether revealing is with the private key: chosen, and decrypting. A plain frame
        takes no key."""
        return is_encrypted and self.unlock.value() == MINE

    def takes_key_file(self, suffix: str, *, is_encrypted: bool) -> bool:
        """Whether a file of ``suffix`` dropped on the window can be the private key."""
        return suffix.lower() == PRIVATE_KEY_SUFFIX and self.uses_key(is_encrypted=is_encrypted)

    def show(self, *, is_encrypted: bool) -> None:
        """The chosen side, and the step's check: a password typed, or the key unlocked.
        Without encryption the cards hide, and the password shows disabled."""
        uses_key = self.uses_key(is_encrypted=is_encrypted)
        is_done = self.private_key.key() is not None if uses_key else bool(self.password.text())
        self.step.set_done(is_encrypted and is_done)
        self.unlock.setVisible(is_encrypted)
        self.password.setVisible(not uses_key)
        self.private_key.setVisible(uses_key)

    def focus_chosen(self) -> None:
        """A click on *My private key*: its passphrase, while its file is chosen and locked.
        Choosing the file waits for *Open…*: nothing opens by itself."""
        if self.unlock.value() == MINE:
            self.private_key.focus_passphrase()

    def key_job(
        self, reveal: RevealWithKey, research: service.ResearchReveal | None
    ) -> tuple[Job, KeyReveal | None]:
        """The job of a reveal with the private key: at once with the key already unlocked,
        or unlocking its file first, whose ``KeyReveal`` comes second, for the key."""
        key = self.private_key.key()

        if key is not None:
            return functools.partial(reveal, key), None

        path = self.private_key.path()

        if path is None:
            raise ValueError("No private key file is chosen")

        key_file = service.PrivateKeyFile(path, self.private_key.passphrase.text())
        labels = service.reveal_step_labels(None, research, key_file)
        unlocking = KeyReveal(key_file, labels, reveal)

        return unlocking, unlocking


def show_no_encryption(combo: QComboBox, ciphers: Sequence[CipherKey], *, is_refused: bool) -> None:
    """No encryption in Research's Encryption combo, greyed out with the reason while the
    private key is chosen, which always decrypts."""
    if CipherId.NONE not in ciphers or not isinstance(model := combo.model(), QStandardItemModel):
        return

    item = model.item(ciphers.index(CipherId.NONE))
    entry = catalog.cipher(CipherId.NONE)
    text = f"{entry.name} · {entry.tier}" + (f" · {NOT_WITH_A_KEY}" if is_refused else "")

    if item is not None and item.text() != text:
        item.setText(text)
        item.setEnabled(not is_refused)
