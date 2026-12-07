"""The Reveal page's Options: a token per option with its current value, and the line each
option's popover says about it. Standard finds the method and cipher by itself, so its first
token only says so; Research names the method, encryption and parameters the hiding used,
which files never carry. A keyfile goes only with a password, so a reveal with the private
key has no Keyfile token."""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from cipherstitch.gui.pages.hide_options import (
    CIPHER,
    KEYFILE,
    METHOD,
    PARAMETERS,
    SAVE,
    parameters_value,
)
from cipherstitch.gui.widgets.common import display_path
from cipherstitch.gui.widgets.options import Token

AUTO = "auto"  # Standard's method token, which has no row
NO_SETTINGS = "no-settings"  # the sheet's note under Research's rows
ROW_LABELS = {  # the Options sheet's rows, in its order; the note follows the parameters
    METHOD: "Method",
    CIPHER: "Encryption",
    PARAMETERS: "Parameters",
    KEYFILE: "Keyfile",
    SAVE: "Save to",
}
NEXT_REVEAL = "For the next reveal"
FINDS_THE_METHOD = "Finds the method by itself"
NO_SETTINGS_NOTE = "Files carry no settings. These must match the ones used for hiding."
NOTES = {
    AUTO: (
        "Standard tries every Recommended method and cipher. To choose them yourself, turn "
        "Research on."
    ),
    METHOD: "Files carry no settings, so this must be the method used for hiding.",
    CIPHER: "The cipher used for hiding.",
    PARAMETERS: "Load the profile the sender exported, or set the same values.",
    KEYFILE: "Only if the sender used one with the password.",
    SAVE: "The revealed file goes here. CipherStitch never replaces an existing file.",
}
KEY_CIPHER_NOTE = "The cipher used for hiding. No encryption doesn't apply with a private key."


@dataclass(frozen=True, slots=True)
class RevealChoices:
    """The values the tokens show. ``method`` and ``cipher`` are names, read in Research
    mode only; ``changed`` counts the Research parameters revealing reads that differ from
    Standard's. ``uses_key``: unlocking with the private key rather than a password."""

    is_research: bool
    is_encrypted: bool
    has_keyfile: bool
    output_dir: Path
    method: str = ""
    cipher: str = ""
    changed: int = 0
    uses_key: bool = False


def reveal_tokens(choices: RevealChoices) -> list[Token]:
    """Standard: that it finds the method; Research: the method, encryption and parameters.
    Then the keyfile when the reveal may decrypt with a password, and the folder the file
    goes to."""
    if choices.is_research:
        tokens = [
            Token(METHOD, "eye-slash", choices.method, "Method"),
            Token(CIPHER, "lock", choices.cipher, "Encryption"),
            Token(PARAMETERS, "flask", parameters_value(choices.changed), "Research parameters"),
        ]
    else:
        tokens = [Token(AUTO, "magic-wand", FINDS_THE_METHOD, "Method")]

    if choices.is_encrypted and not choices.uses_key:
        keyfile = "Keyfile" if choices.has_keyfile else "No keyfile"
        tokens.append(Token(KEYFILE, "key", keyfile, "Keyfile"))

    return [*tokens, Token(SAVE, "folder", display_path(choices.output_dir), "Save to")]


def reveal_notes(choices: RevealChoices) -> Mapping[str, str]:
    """The popovers' lines: with the private key, the cipher's says No encryption is out."""
    return {**NOTES, CIPHER: KEY_CIPHER_NOTE} if choices.uses_key else NOTES
