"""Password inputs: a line edit that can show its text, and a pair side by side (a passphrase
suggestion and the eye in the first, "Repeat password" in the second) over a 4-segment
strength meter with one label: a mismatch, the mode's minimum, the suggestion's note, the
strength and the key derivation, or a hint while empty. The Hide page's pair sets a password,
the Keys sheet's a private key's passphrase."""

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLineEdit, QVBoxLayout, QWidget

from cipherstitch import kdf, service, standard
from cipherstitch.gui import theme
from cipherstitch.gui.widgets.common import label
from cipherstitch.password import STRENGTH_LABELS, password_strength

_SEGMENTS = 4
# The label's least width, so the meter keeps its length while the strength changes. The
# longest strength is "Very strong · PBKDF2-SHA256" (Research's crypto.kdf), 184 px in Inter
# at 12 px; longer texts (the suggestion's note) take the room they need from the meter.
_STRENGTH_LABEL_WIDTH = 190
_WEAKEST_TYPED = 1  # a typed password reads at least "Weak", even at zxcvbn's score 0
SUGGEST = "Suggest a passphrase"
SUGGESTION_NOTE = (
    "Write this passphrase down or keep it in a password manager. It can't be recovered."
)
SUGGESTION_TIP = "The dice button suggests a passphrase that qualifies."
MISMATCH = "The {noun}s don't match"
USE_THE_DICE = "Use the dice for a strong passphrase"


class PasswordEdit(QLineEdit):
    """A masked line edit with a trailing eye button that shows or hides the text, which the
    button calls ``noun`` ("Show password")."""

    def __init__(
        self, placeholder: str, parent: QWidget | None = None, *, noun: str = "password"
    ) -> None:
        super().__init__(parent, echoMode=QLineEdit.EchoMode.Password, placeholderText=placeholder)
        self._noun = noun
        self.visibility_toggle = self.addAction(
            theme.icon("eye", theme.MUTED), QLineEdit.ActionPosition.TrailingPosition
        )
        self.visibility_toggle.setCheckable(True)
        self.visibility_toggle.toggled.connect(self._show_text)
        self._show_text(False)

    def _show_text(self, is_shown: bool) -> None:
        self.setEchoMode(QLineEdit.EchoMode.Normal if is_shown else QLineEdit.EchoMode.Password)
        self.visibility_toggle.setIcon(theme.icon("eye-slash" if is_shown else "eye", theme.MUTED))
        text = f"Hide {self._noun}" if is_shown else f"Show {self._noun}"
        self.visibility_toggle.setText(text)  # read out, not drawn: the button shows the icon
        self.visibility_toggle.setToolTip(text)


class PasswordField(QWidget):
    """The pair for a new ``noun``: "password", or a private key's "passphrase"."""

    def __init__(self, parent: QWidget | None = None, *, noun: str = "password") -> None:
        super().__init__(parent)
        self._noun = noun
        self.line_edit = PasswordEdit(noun.capitalize(), noun=noun)
        self.suggest_action = self.line_edit.addAction(
            theme.icon("dice-five", theme.MUTED), QLineEdit.ActionPosition.TrailingPosition
        )
        self.suggest_action.setText(SUGGEST)  # read out, not drawn
        self.suggest_action.setToolTip(SUGGEST)
        self.suggest_action.triggered.connect(self._suggest)
        self.repeat_edit = PasswordEdit(f"Repeat {noun}", noun=noun)
        # One eye, in the first field, shows or hides both.
        self.repeat_edit.visibility_toggle.setVisible(False)
        self.line_edit.visibility_toggle.toggled.connect(
            self.repeat_edit.visibility_toggle.setChecked
        )
        self._segments = [QFrame() for _ in range(_SEGMENTS)]
        self.strength_label = label(role="muted")
        self.strength_label.setMinimumWidth(_STRENGTH_LABEL_WIDTH)
        self.strength_label.setAlignment(
            Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        )
        self._min_strength = 0
        self._needs = ""
        self._kdf_name = kdf.Function.ARGON2ID.label
        self._suggestion: str | None = None

        fields = QHBoxLayout()
        fields.setSpacing(8)
        fields.addWidget(self.line_edit, 1)
        fields.addWidget(self.repeat_edit, 1)
        meter = QHBoxLayout()
        meter.setSpacing(4)

        for segment in self._segments:
            segment.setProperty("role", "strengthSegment")
            meter.addWidget(segment, 1)

        row = QHBoxLayout()
        row.setSpacing(12)
        row.addLayout(meter, 1)
        row.addWidget(self.strength_label)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        layout.addLayout(fields)
        layout.addLayout(row)
        self.line_edit.textChanged.connect(self._show_state)
        self.repeat_edit.textChanged.connect(self._show_state)
        self._show_state()

    def text(self) -> str:
        return self.line_edit.text()

    def is_confirmed(self) -> bool:
        return self.repeat_edit.text() == self.line_edit.text()

    def is_mismatched(self) -> bool:
        """The repeat input has text that differs from the password."""
        return bool(self.repeat_edit.text()) and not self.is_confirmed()

    def set_min_strength(self, strength: int, needs: str, reason: str) -> None:
        """Require ``strength`` (0 requires nothing). While a typed password is weaker, the
        label says so and then ``needs`` ("Standard needs very strong"). ``reason``, with how
        to get such a password, is the tooltip of the meter."""
        self._min_strength = strength
        self._needs = needs
        tooltip = f"{reason} {SUGGESTION_TIP}" if reason else ""

        for widget in (*self._segments, self.strength_label):
            widget.setToolTip(tooltip)

        self._show_state()

    def require_mode_minimum(self, minimum: int, *, is_research: bool) -> None:
        """Require the strength the mode needs, ``minimum``, as the service checks it: the
        label names the mode's rule, and the meter's tooltip says why."""
        name = STRENGTH_LABELS[minimum].lower()
        needs = f"Needs {name}" if is_research else f"Standard needs {name}"
        reason = standard.password_minimum(minimum, is_research=is_research, what=self._noun)
        self.set_min_strength(minimum, needs, reason)

    def set_kdf_name(self, name: str) -> None:
        """What derives the key, shown beside the strength."""
        self._kdf_name = name
        self._show_state()

    def is_strong_enough(self) -> bool:
        return password_strength(self.text()) >= self._min_strength

    def _suggest(self) -> None:
        """Fills both inputs with a new passphrase and shows it, with a note to keep it."""
        self._suggestion = service.new_passphrase()
        self.line_edit.setText(self._suggestion)
        self.repeat_edit.setText(self._suggestion)
        self.line_edit.visibility_toggle.setChecked(True)
        self._show_state()

    def _show_state(self) -> None:
        """The meter and its label, and the repeat input's mismatch. An edit forgets the
        suggestion."""
        password = self.text()

        if password != self._suggestion:
            self._suggestion = None

        strength = password_strength(password)

        for index, segment in enumerate(self._segments):
            if segment.property("filled") != (index < strength):
                theme.set_property(segment, "filled", index < strength)

        text, is_warning = self._strength_text(password, strength)
        self.strength_label.setText(text)
        role = "warning" if is_warning else "muted"

        if self.strength_label.property("role") != role:
            theme.set_property(self.strength_label, "role", role)

        if self.repeat_edit.property("error") != self.is_mismatched():
            theme.set_property(self.repeat_edit, "error", self.is_mismatched())

    def _strength_text(self, password: str, strength: int) -> tuple[str, bool]:
        """What the label says, and whether it is a warning."""
        name = STRENGTH_LABELS[max(strength, _WEAKEST_TYPED)]

        if self.is_mismatched():
            return MISMATCH.format(noun=self._noun), True

        if password and strength < self._min_strength:
            return f"{name}. {self._needs}", True

        if self._suggestion is not None:
            return SUGGESTION_NOTE, False

        if password:
            return f"{name} · {self._kdf_name}", False

        return USE_THE_DICE, False
