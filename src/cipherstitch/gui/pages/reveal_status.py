"""What the Reveal page says about its state and about a reveal that found nothing or a
private key that didn't unlock, worked out from plain values so that every case can be
tested without a window: the footer's status, whether Reveal can run, and the error block's
title and hints.

``payload.NOT_FOUND_MESSAGE`` stays the command line's and the API's wording; the app says
the same in a short title and lines on what to check."""

from dataclasses import dataclass

from cipherstitch import payload
from cipherstitch.catalog import CipherId
from cipherstitch.errors import NoHiddenDataError
from cipherstitch.gui.messages import sentence
from cipherstitch.gui.pages.hide_status import READY, Status, StatusKind
from cipherstitch.service_types import ResearchReveal

CHOOSE_FILE = "Choose the file to reveal"
OPEN_YOUR_KEY = "Open your private key"
ENTER_KEY_PHRASE = "Enter the passphrase of your private key"
REVEALED = "Revealed"
NOTHING_FOUND = "Nothing found with this password."
NOTHING_FOUND_PLAIN = "Nothing found."  # Research's No encryption tries no password
CANT_TELL = (
    "The password may be wrong, the file may have changed after hiding, or it holds nothing. "
    "CipherStitch can't tell which."
)
CANT_TELL_PLAIN = (
    "The file may have changed after hiding, or it holds nothing. CipherStitch can't tell which."
)
ENCRYPTED_HINT = "Encrypted? Enter the password used for hiding."
KEY_HINT = "Hidden for your key? Choose My private key above."
STANDARD_HINT = "Hidden in Research mode? Turn Research on and set the same options."
RESEARCH_HINT = (
    "Check the method, encryption and parameters. They must match the ones used for hiding exactly."
)
NOTHING_FOR_KEY = "Nothing found for this key."
KEY_CANT_TELL = (
    "It may be hidden for another key or with a password, changed after hiding, or hold "
    "nothing. CipherStitch can't tell which."
)
ASK_THE_SENDER = "Ask the sender which fingerprint they used. Yours is {fingerprint}."
COULDNT_UNLOCK = "Couldn't unlock {name}. Wrong passphrase, or not a CipherStitch private key."


@dataclass(frozen=True, slots=True)
class RevealState:
    """What the footer's status depends on. ``problem`` says why the chosen file was refused
    or why the last reveal failed, other than finding nothing; ``is_revealed`` holds while the
    result card shows. ``uses_key``: unlocking with the private key, whose file may be chosen
    (``has_key_file``) and unlocked already, or else needs its passphrase."""

    has_file: bool = False
    problem: str | None = None
    is_revealed: bool = False
    uses_key: bool = False
    has_key_file: bool = False
    is_unlocked: bool = False
    has_passphrase: bool = False


@dataclass(frozen=True, slots=True)
class Failure:
    """The error block's title and its lines on what to check. ``is_not_found``: nothing was
    found, which may be the password's fault, rather than a payload found damaged."""

    title: str
    hints: tuple[str, ...] = ()
    is_not_found: bool = False
    is_wrong_passphrase: bool = False  # the private key didn't unlock


def reveal_status(state: RevealState) -> Status:
    """The footer's status: what went wrong, the file revealed, or the next thing to do."""
    if state.problem is not None:
        return Status(StatusKind.ERROR, state.problem)

    if state.is_revealed:
        return Status(StatusKind.DONE, REVEALED)

    if not state.has_file:
        return Status(StatusKind.NEXT, CHOOSE_FILE)

    if state.uses_key and not state.has_key_file:
        return Status(StatusKind.NEXT, OPEN_YOUR_KEY)

    if state.uses_key and not state.is_unlocked and not state.has_passphrase:
        return Status(StatusKind.NEXT, ENTER_KEY_PHRASE)

    return Status(StatusKind.READY, READY)


def is_ready(state: RevealState) -> bool:
    """Whether Reveal can run: a file, and with the private key, the key unlocked or its file
    and passphrase. An empty password is fine: the payload may be unencrypted."""
    if not state.has_file:
        return False

    if not state.uses_key:
        return True

    return state.is_unlocked or (state.has_key_file and state.has_passphrase)


def failure(
    error: NoHiddenDataError, password: str | None, research: ResearchReveal | None
) -> Failure:
    """What to say when a reveal with these inputs raised ``error``. Nothing found is one
    error whatever the cause: the lines say what may be wrong, how to install what could not
    be tried, the password or the private key if no password was typed and the payload may
    be encrypted (Standard mode always encrypts), then the mode's choices. A payload found
    damaged says so alone."""
    if not payload.is_not_found(error):
        return Failure(sentence(str(error)))

    may_decrypt = research is None or research.cipher != CipherId.NONE
    title, cant_tell = (
        (NOTHING_FOUND, CANT_TELL) if may_decrypt else (NOTHING_FOUND_PLAIN, CANT_TELL_PLAIN)
    )
    secret_hints = (ENCRYPTED_HINT, KEY_HINT) if password is None and may_decrypt else ()
    hints = (cant_tell, *_install(error), *secret_hints, _mode_hint(research))

    return Failure(title, hints, is_not_found=True)


def key_failure(
    error: NoHiddenDataError, fingerprint: str | None, research: ResearchReveal | None
) -> Failure:
    """What to say when a reveal with the private key whose fingerprint is ``fingerprint``
    raised ``error``: nothing found, which may be another key's file, with the fingerprint to
    ask the sender about, then the mode's choices; or a payload found damaged, alone."""
    if not payload.is_not_found(error):
        return Failure(sentence(str(error)))

    ask = () if fingerprint is None else (ASK_THE_SENDER.format(fingerprint=fingerprint),)
    hints = (KEY_CANT_TELL, *_install(error), *ask, _mode_hint(research))

    return Failure(NOTHING_FOR_KEY, hints, is_not_found=True)


def unlock_failure(name: str) -> Failure:
    """The private key file ``name`` didn't unlock: a wrong passphrase, or a file of the right
    size that isn't a private key, which nobody can tell apart."""
    return Failure(COULDNT_UNLOCK.format(name=name), is_wrong_passphrase=True)


def _install(error: NoHiddenDataError) -> tuple[str, ...]:
    """How to install what a method that may hold the payload needs."""
    return () if error.hint is None else (sentence(error.hint),)


def _mode_hint(research: ResearchReveal | None) -> str:
    return STANDARD_HINT if research is None else RESEARCH_HINT
