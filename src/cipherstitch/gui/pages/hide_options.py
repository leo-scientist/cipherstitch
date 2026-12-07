"""The Hide page's Options: a token per option with its current value, the line each
option's popover says about it, and the Options sheet's subtitle."""

from dataclasses import dataclass
from pathlib import Path

from cipherstitch.gui.widgets.common import display_path
from cipherstitch.gui.widgets.options import Token

METHOD = "method"
CIPHER = "cipher"
KEYFILE = "keyfile"
PARAMETERS = "params"
SAVE = "save"
ROW_LABELS = {  # the Options sheet's rows, in its order
    METHOD: "Method",
    CIPHER: "Encryption",
    KEYFILE: "Keyfile",
    PARAMETERS: "Parameters",
    SAVE: "Save as",
}
NO_OUTPUT = "Not chosen yet"
NEXT_HIDE = "For the next hide"
_STANDARD_METHOD_NOTE = (
    "The Recommended method for this kind of file. Turn Research on for the others."
)
_RESEARCH_METHOD_NOTE = "Every method for this file. Reveal must use the same one."
_CIPHER_NOTE = "The Recommended ciphers are equally safe. Reveal finds the cipher by itself."
_KEYFILE_NOTE = "A file needed together with the password. Lose it, and the payload is lost too."
_PARAMETERS_NOTE = "Format parameters must match when revealing. Export a profile to keep them."
_NEVER_REPLACES = "CipherStitch never replaces an existing file."


@dataclass(frozen=True, slots=True)
class HideChoices:
    """The values the tokens show."""

    method: str  # its name
    cipher: str
    is_encrypted: bool
    has_keyfile: bool
    is_research: bool
    changed: int  # Research parameters set apart from Standard, among those hiding reads
    is_format_changed: bool  # one of them is a Format parameter, which Reveal needs too
    output: Path | None


def parameters_value(changed: int) -> str:
    """The Research parameters token's value: how many differ from Standard's."""
    return f"{changed} changed" if changed else "Standard parameters"


def hide_tokens(choices: HideChoices) -> list[Token]:
    """Method, encryption, the keyfile when encrypting, Research's parameters, the output."""
    changed = parameters_value(choices.changed)
    output = NO_OUTPUT if choices.output is None else choices.output.name
    tokens = [
        Token(METHOD, "eye-slash", choices.method, "Method"),
        Token(CIPHER, "lock", choices.cipher, "Encryption", is_warning=not choices.is_encrypted),
    ]

    if choices.is_encrypted:
        tokens.append(
            Token(KEYFILE, "key", "Keyfile" if choices.has_keyfile else "No keyfile", "Keyfile")
        )

    if choices.is_research:
        tokens.append(
            Token(PARAMETERS, "flask", changed, "Research parameters", choices.is_format_changed)
        )

    return [*tokens, Token(SAVE, "floppy-disk", output, "Save as")]


def hide_notes(choices: HideChoices) -> dict[str, str]:
    """What each option's popover says about it. The output goes to the carrier kind's media
    folder (Pictures, Music, Documents) unless chosen, so the note names its folder."""
    method = _RESEARCH_METHOD_NOTE if choices.is_research else _STANDARD_METHOD_NOTE
    output = choices.output
    save = (
        _NEVER_REPLACES
        if output is None
        else f"Saved in {display_path(output.parent)}. {_NEVER_REPLACES}"
    )

    return {
        METHOD: method,
        CIPHER: _CIPHER_NOTE,
        KEYFILE: _KEYFILE_NOTE,
        PARAMETERS: _PARAMETERS_NOTE,
        SAVE: save,
    }


def sheet_subtitle(carrier: Path | None, output: Path | None) -> str:
    """E.g. ``harbour.png → harbour-2.png``."""
    if carrier is None or output is None:
        return NEXT_HIDE

    return f"{carrier.name} → {output.name}"
