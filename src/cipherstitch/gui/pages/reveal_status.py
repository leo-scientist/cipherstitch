"""What the Reveal page says about its state and about a reveal that found nothing, worked
out from plain values so that every case can be tested without a window: the footer's
status and the error block's title and hints.

``payload.NOT_FOUND_MESSAGE`` stays the command line's and the API's wording; the app says
the same in a short title and lines on what to check."""

from dataclasses import dataclass

from cipherstitch import payload
from cipherstitch.catalog import CipherId
from cipherstitch.errors import NoHiddenDataError
from cipherstitch.gui.pages.hide_status import READY, Status, StatusKind
from cipherstitch.service_types import ResearchReveal

CHOOSE_FILE = "Choose the file to reveal"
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
STANDARD_HINT = "Hidden in Research mode? Turn Research on and set the same options."
RESEARCH_HINT = (
    "Check the method, encryption and parameters. They must match the ones used for hiding exactly."
)


@dataclass(frozen=True, slots=True)
class RevealState:
    """What the footer's status depends on. ``problem`` says why the chosen file was refused
    or why the last reveal failed, other than finding nothing; ``is_revealed`` holds while the
    result card shows."""

    has_file: bool = False
    problem: str | None = None
    is_revealed: bool = False


@dataclass(frozen=True, slots=True)
class Failure:
    """The error block's title and its lines on what to check. ``is_not_found``: nothing was
    found, which may be the password's fault, rather than a payload found damaged."""

    title: str
    hints: tuple[str, ...] = ()
    is_not_found: bool = False


def reveal_status(state: RevealState) -> Status:
    """The footer's status: what went wrong, the file revealed, or the next thing to do."""
    if state.problem is not None:
        return Status(StatusKind.ERROR, state.problem)

    if state.is_revealed:
        return Status(StatusKind.DONE, REVEALED)

    if not state.has_file:
        return Status(StatusKind.NEXT, CHOOSE_FILE)

    return Status(StatusKind.READY, READY)


def failure(
    error: NoHiddenDataError, password: str | None, research: ResearchReveal | None
) -> Failure:
    """What to say when a reveal with these inputs raised ``error``. Nothing found is one
    error whatever the cause: the lines say what may be wrong, how to install what could not
    be tried, the password if none was typed and the payload may be encrypted (Standard mode
    always encrypts), then the mode's choices. A payload found damaged says so alone."""
    if not payload.is_not_found(error):
        return Failure(_sentence(str(error)))

    may_decrypt = research is None or research.cipher != CipherId.NONE
    title, cant_tell = (
        (NOTHING_FOUND, CANT_TELL) if may_decrypt else (NOTHING_FOUND_PLAIN, CANT_TELL_PLAIN)
    )
    install = () if error.hint is None else (_sentence(error.hint),)
    password_hint = (ENCRYPTED_HINT,) if password is None and may_decrypt else ()
    mode = STANDARD_HINT if research is None else RESEARCH_HINT

    return Failure(title, (cant_tell, *install, *password_hint, mode), is_not_found=True)


def _sentence(text: str) -> str:
    return text if text.endswith(".") else f"{text}."
