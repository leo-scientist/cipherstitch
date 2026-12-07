"""The Hide page's third step, *Who can open it*: anyone with the password, or one person by
their public key. A hide uses a password or a public key, never both; a keyfile goes only
with a password, and a public key always encrypts (public-key plan D11, which the service
enforces). Without encryption the step is one warning line. The Options' Key exchange row
lives here too, since only a public key has one: *Classical | Hybrid post-quantum*, as the
service resolves it (public-key plan D5, D6), Hybrid by default for a PQ-ready key in Research
mode each time a key is chosen or Research is turned on."""

from collections.abc import Mapping

from PySide6.QtCore import QSignalBlocker

from cipherstitch import service
from cipherstitch.catalog import CipherId, CipherKey
from cipherstitch.gui import theme
from cipherstitch.gui.pages.base import STEP_BODY_SPACING
from cipherstitch.gui.pages.hide_options import key_exchange_note
from cipherstitch.gui.widgets.choice_cards import Choice, ChoiceCards
from cipherstitch.gui.widgets.common import column, icon_label, label, row
from cipherstitch.gui.widgets.password import PasswordField
from cipherstitch.gui.widgets.recipient import RecipientField
from cipherstitch.gui.widgets.segmented import SegmentedControl
from cipherstitch.gui.widgets.steps import StepHeader

ANYONE = "password"  # with the password
ONE_PERSON = "key"  # by their public key
CHOICES = (
    Choice(ANYONE, "password", "Anyone with the password", "You share the password yourself"),
    Choice(
        ONE_PERSON, "identification-card", "One person, by their public key", "No password to share"
    ),
)
NO_ENCRYPTION = "Anyone who finds it. Encryption is off in Options."
NOT_WITH_A_KEY = "Not with a public key"  # No encryption's line in the picker
ALWAYS_ENCRYPTS = (
    "A public key always encrypts. Choose Anyone with the password to hide without encryption."
)
CLASSICAL = "classical"  # the Key exchange segments
HYBRID = "hybrid"
EXCHANGES = ((CLASSICAL, "Classical", ""), (HYBRID, "Hybrid post-quantum", "atom"))
EXPERIMENTAL = "Experimental"
HYBRID_TIP = "X25519 + ML-KEM-768"
RESEARCH_ONLY = "Research mode only"
NEEDS_PQ_READY = "Needs a PQ-ready public key"
_WARNING_ICON_SIZE = 15
_NOTE_SPACING = 4

CipherReasons = dict[CipherKey, str]


class HideSecret:
    """Step 3's widgets, which the page lays out (``widget``) and reads: the choice
    (``lock``), the password pair, the recipient's public key, the warning without
    encryption, and the Options' Key exchange row (``key_exchange``: ``exchange`` over its
    note, whose ``changed`` comes only from the user). Both the password and the key stay as
    they are while the other choice shows, until the window closes."""

    def __init__(self) -> None:
        self._is_classical_chosen = False  # over Hybrid, for the key in, while it can run
        self.step = StepHeader(3, "Who can open it")
        self.lock = ChoiceCards(CHOICES)
        self.password = PasswordField()
        self.recipient = RecipientField()
        self.no_encryption_warning = row(
            icon_label("warning-circle", theme.ACCENT_300, _WARNING_ICON_SIZE),
            label(NO_ENCRYPTION, "warning"),
        )
        self.widget = column(
            self.step,
            self.lock,
            self.password,
            self.recipient,
            self.no_encryption_warning,
            spacing=STEP_BODY_SPACING,
        )
        self.exchange = SegmentedControl(EXCHANGES, tags={HYBRID: EXPERIMENTAL})
        self.exchange.setAccessibleName("Key exchange")
        self.exchange.changed.connect(self._on_exchange)  # before the page's refresh
        self.key_exchange_note = label(role="muted", wrap=True)
        self.key_exchange = column(self.exchange, self.key_exchange_note, spacing=_NOTE_SPACING)
        self.recipient.changed.connect(self.reset_key_exchange)  # before the page's refresh

    def post_quantum(self, key: service.PublicKey | None, *, is_research: bool) -> bool | None:
        """The key exchange for ``key``, as ``HideOptions.post_quantum`` takes it: no choice
        without a key (the service refuses one), hybrid post-quantum while it can run and
        classical isn't chosen, else classical."""
        if key is None:
            return None

        can_be_hybrid = _hybrid_problem(key, is_research=is_research) is None

        return can_be_hybrid and not self._is_classical_chosen

    def reset_key_exchange(self) -> None:
        """Back to the mode's default, Hybrid for a PQ-ready key in Research mode: a key was
        chosen or cleared, or the mode changed (D6, "each time a key is chosen")."""
        self._is_classical_chosen = False

    def show_key_exchange(self, options: service.HideOptions) -> None:
        """The Key exchange row for ``options``: the exchange they resolve to, Hybrid off with
        the reason while it can't run, and the note."""
        problem = _hybrid_problem(options.recipient, is_research=options.is_research)
        is_hybrid = options.key_exchange is service.KeyExchange.POST_QUANTUM
        hybrid = self.exchange.button(HYBRID)

        with QSignalBlocker(self.exchange):  # the user's choice, not this display, is kept
            self.exchange.set_value(HYBRID if is_hybrid else CLASSICAL)

        hybrid.setEnabled(problem is None)
        hybrid.setToolTip(HYBRID_TIP if problem is None else problem)
        hybrid.setAccessibleDescription("" if problem is None else problem)
        self.key_exchange_note.setText(key_exchange_note(options))

    def uses_key(self, *, is_encrypted: bool) -> bool:
        """Whether hiding is for a public key: chosen, and encrypting. Without a cipher the
        choice is hidden and nothing is locked."""
        return is_encrypted and self.lock.value() == ONE_PERSON

    def show(self, *, is_encrypted: bool, is_done: bool) -> None:
        """The chosen side, or the warning without encryption; the step's check."""
        uses_key = self.uses_key(is_encrypted=is_encrypted)
        self.step.set_done(is_done)
        self.lock.setVisible(is_encrypted)
        self.password.setVisible(is_encrypted and not uses_key)
        self.recipient.setVisible(uses_key)
        self.no_encryption_warning.setVisible(not is_encrypted)

    def focus_chosen(self) -> None:
        """A click on *One person*: the paste field, while no key is in. The arrow keys move
        the focus back to the cards after this, so the keyboard keeps its place."""
        if self.lock.value() == ONE_PERSON and self.recipient.key() is None:
            self.recipient.edit.setFocus()

    def refused_ciphers(
        self, reasons: Mapping[CipherKey, str], *, is_encrypted: bool
    ) -> tuple[CipherReasons, CipherReasons]:
        """``reasons`` the ciphers can't run, plus No encryption with a public key, and the
        lines the picker shows in place of their summaries."""
        if not self.uses_key(is_encrypted=is_encrypted):
            return dict(reasons), {}

        return {**reasons, CipherId.NONE: ALWAYS_ENCRYPTS}, {CipherId.NONE: NOT_WITH_A_KEY}

    def _on_exchange(self, value: str) -> None:
        self._is_classical_chosen = value == CLASSICAL


def _hybrid_problem(key: service.PublicKey | None, *, is_research: bool) -> str | None:
    """Why Hybrid post-quantum can't be chosen: Standard mode, no ML-KEM (the service's
    reasons, the first said as the design says it), or a key with no post-quantum part."""
    reason = service.post_quantum_reason(is_research=is_research)

    if reason is not None:
        return reason if is_research else RESEARCH_ONLY

    if key is None or key.kind is not service.KeyKind.POST_QUANTUM:
        return NEEDS_PQ_READY

    return None
