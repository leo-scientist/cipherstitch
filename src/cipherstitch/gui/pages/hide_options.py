"""The Hide page's Options: a token per option with its current value, the line each
option's popover says about it, and the Options sheet's subtitle."""

from dataclasses import dataclass
from pathlib import Path

from cipherstitch import service
from cipherstitch.gui.messages import sentence
from cipherstitch.gui.widgets.common import display_path
from cipherstitch.gui.widgets.options import Token

METHOD = "method"
CIPHER = "cipher"
KEYFILE = "keyfile"
KEY_EXCHANGE = "kex"
PARAMETERS = "params"
SAVE = "save"
ROW_LABELS = {  # the Options sheet's rows, in its order
    METHOD: "Method",
    CIPHER: "Encryption",
    KEYFILE: "Keyfile",
    KEY_EXCHANGE: "Key exchange",
    PARAMETERS: "Parameters",
    SAVE: "Save as",
}
NO_OUTPUT = "Not chosen yet"
NEXT_HIDE = "For the next hide"
CLASSICAL_KEY_EXCHANGE = "Classical key exchange"
HYBRID_KEY_EXCHANGE = "Hybrid post-quantum"
NO_KEY_YET = "Chosen once their key is in."
CLASSICAL_KEY = "Their key is classical, so classical it is."
_STANDARD_METHOD_NOTE = (
    "The Recommended method for this kind of file. Turn Research on for the others."
)
_RESEARCH_METHOD_NOTE = "Every method for this file. Reveal must use the same one."
_CIPHER_NOTE = "The Recommended ciphers are equally safe. Reveal finds the cipher by itself."
_KEY_CIPHER_NOTE = (
    "With a public key the payload is always encrypted. The Recommended ciphers are equally safe."
)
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
    uses_key: bool = False  # for one person's public key: Key exchange instead of Keyfile
    is_hybrid: bool = False  # the key exchange resolved is hybrid post-quantum


def parameters_value(changed: int) -> str:
    """The Research parameters token's value: how many differ from Standard's."""
    return f"{changed} changed" if changed else "Standard parameters"


def key_exchange_note(options: service.HideOptions) -> str:
    """What the Key exchange row says: the service's note, else that the key will decide
    before one is in, or that a classical key stays classical in Standard mode. Without
    ML-KEM, a PQ-ready key in Research mode gets the reason Hybrid is off, which nothing else
    on screen says but a tooltip."""
    key = options.recipient

    if key is None:
        return NO_KEY_YET

    if options.is_research and key.kind is service.KeyKind.POST_QUANTUM:
        reason = service.post_quantum_reason(is_research=True)

        if reason is not None:
            return sentence(reason)

    return service.key_exchange_note(options) or CLASSICAL_KEY


def hide_tokens(choices: HideChoices) -> list[Token]:
    """Method, encryption, the keyfile with a password or the key exchange with a public key,
    Research's parameters, the output."""
    changed = parameters_value(choices.changed)
    output = NO_OUTPUT if choices.output is None else choices.output.name
    tokens = [
        Token(METHOD, "eye-slash", choices.method, "Method"),
        Token(CIPHER, "lock", choices.cipher, "Encryption", is_warning=not choices.is_encrypted),
    ]

    if choices.uses_key:
        exchange = HYBRID_KEY_EXCHANGE if choices.is_hybrid else CLASSICAL_KEY_EXCHANGE
        tokens.append(Token(KEY_EXCHANGE, "atom", exchange, "Key exchange", choices.is_hybrid))
    elif choices.is_encrypted:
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
    folder (Pictures, Music, Documents) unless chosen, so the note names its folder. The Key
    exchange row says its note itself, in the sheet too."""
    method = _RESEARCH_METHOD_NOTE if choices.is_research else _STANDARD_METHOD_NOTE
    output = choices.output
    save = (
        _NEVER_REPLACES
        if output is None
        else f"Saved in {display_path(output.parent)}. {_NEVER_REPLACES}"
    )

    return {
        METHOD: method,
        CIPHER: _KEY_CIPHER_NOTE if choices.uses_key else _CIPHER_NOTE,
        KEYFILE: _KEYFILE_NOTE,
        PARAMETERS: _PARAMETERS_NOTE,
        SAVE: save,
    }


def sheet_subtitle(carrier: Path | None, output: Path | None) -> str:
    """E.g. ``harbour.png → harbour-2.png``."""
    if carrier is None or output is None:
        return NEXT_HIDE

    return f"{carrier.name} → {output.name}"
