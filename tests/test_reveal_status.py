"""What the Reveal page's footer and error block say for each state (no window or Qt
needed)."""

import pytest

from cipherstitch import catalog, payload
from cipherstitch.catalog import CipherId, MethodId
from cipherstitch.errors import NoHiddenDataError
from cipherstitch.gui.pages.hide_status import READY, Status, StatusKind
from cipherstitch.gui.pages.reveal_status import (
    CANT_TELL,
    CANT_TELL_PLAIN,
    CHOOSE_FILE,
    ENCRYPTED_HINT,
    NOTHING_FOUND,
    NOTHING_FOUND_PLAIN,
    RESEARCH_HINT,
    REVEALED,
    STANDARD_HINT,
    Failure,
    RevealState,
    failure,
    reveal_status,
)
from cipherstitch.service_types import ResearchReveal

NOT_FOUND = NoHiddenDataError(payload.NOT_FOUND_MESSAGE)
TYPED = "quiet harbour 47 lanterns"


@pytest.mark.parametrize(
    ("state", "status"),
    [
        (RevealState(), Status(StatusKind.NEXT, CHOOSE_FILE)),
        (RevealState(has_file=True), Status(StatusKind.READY, READY)),
        (RevealState(has_file=True, is_revealed=True), Status(StatusKind.DONE, REVEALED)),
        (
            RevealState(problem=".fxb files can't carry a payload"),
            Status(StatusKind.ERROR, ".fxb files can't carry a payload"),  # a refused file
        ),
        (
            RevealState(has_file=True, problem="note.txt already exists in /out"),
            Status(StatusKind.ERROR, "note.txt already exists in /out"),
        ),
    ],
    ids=["empty", "ready", "revealed", "refused", "failed"],
)
def test_the_status_says_what_went_wrong_or_what_is_next(
    state: RevealState, status: Status
) -> None:
    assert reveal_status(state) == status


def _research(cipher: CipherId) -> ResearchReveal:
    return ResearchReveal(MethodId.LSB, cipher)


@pytest.mark.parametrize(
    ("password", "research", "shown"),
    [
        (None, None, Failure(NOTHING_FOUND, (CANT_TELL, ENCRYPTED_HINT, STANDARD_HINT), True)),
        (TYPED, None, Failure(NOTHING_FOUND, (CANT_TELL, STANDARD_HINT), True)),
        (
            None,
            _research(catalog.DEFAULT_CIPHER),
            Failure(NOTHING_FOUND, (CANT_TELL, ENCRYPTED_HINT, RESEARCH_HINT), True),
        ),
        (  # a plain frame takes no password, so none was tried
            None,
            _research(CipherId.NONE),
            Failure(NOTHING_FOUND_PLAIN, (CANT_TELL_PLAIN, RESEARCH_HINT), True),
        ),
        (
            TYPED,
            _research(catalog.DEFAULT_CIPHER),
            Failure(NOTHING_FOUND, (CANT_TELL, RESEARCH_HINT), True),
        ),
    ],
    ids=["standard", "standard-password", "research", "research-plain", "research-password"],
)
def test_nothing_found_hints_at_what_the_reveal_lacked(
    password: str | None, research: ResearchReveal | None, shown: Failure
) -> None:
    assert failure(NOT_FOUND, password, research) == shown


def test_nothing_found_keeps_the_install_hint_and_a_key_reveals_wording() -> None:
    """The skipped channels' install hint is one more line; a key reveal's message (Part B's)
    is a not-found too."""
    missing = NoHiddenDataError(payload.NOT_FOUND_MESSAGE, "X needs the jpeg extra")
    for_a_key = NoHiddenDataError(payload.KEY_NOT_FOUND_MESSAGE)

    assert failure(missing, TYPED, None).hints == (
        CANT_TELL,
        "X needs the jpeg extra.",
        STANDARD_HINT,
    )
    assert failure(for_a_key, TYPED, None).is_not_found


def test_a_payload_found_damaged_says_so_alone() -> None:
    truncated = failure(NoHiddenDataError("Hidden data is truncated"), None, None)

    assert truncated == Failure("Hidden data is truncated.")
    assert not truncated.is_not_found
