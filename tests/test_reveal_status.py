"""What the Reveal page's footer and error block say for each state (no window or Qt
needed)."""

import pytest

from cipherstitch import catalog, payload
from cipherstitch.catalog import CipherId, MethodId
from cipherstitch.errors import NoHiddenDataError
from cipherstitch.gui.pages.hide_status import READY, Status, StatusKind
from cipherstitch.gui.pages.reveal_status import (
    ASK_THE_SENDER,
    CANT_TELL,
    CANT_TELL_PLAIN,
    CHOOSE_FILE,
    ENCRYPTED_HINT,
    ENTER_KEY_PHRASE,
    KEY_CANT_TELL,
    KEY_HINT,
    NOTHING_FOR_KEY,
    NOTHING_FOUND,
    NOTHING_FOUND_PLAIN,
    OPEN_YOUR_KEY,
    RESEARCH_HINT,
    REVEALED,
    STANDARD_HINT,
    Failure,
    RevealState,
    failure,
    is_ready,
    key_failure,
    reveal_status,
    unlock_failure,
)
from cipherstitch.service_types import ResearchReveal

NOT_FOUND = NoHiddenDataError(payload.NOT_FOUND_MESSAGE)
KEY_NOT_FOUND = NoHiddenDataError(payload.KEY_NOT_FOUND_MESSAGE)
TYPED = "quiet harbour 47 lanterns"
FINGERPRINT = "4F2A 9C1B 77D0 1E4C 88AB"
WITH_KEY = RevealState(has_file=True, uses_key=True)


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
        (
            None,
            None,
            Failure(NOTHING_FOUND, (CANT_TELL, ENCRYPTED_HINT, KEY_HINT, STANDARD_HINT), True),
        ),
        (TYPED, None, Failure(NOTHING_FOUND, (CANT_TELL, STANDARD_HINT), True)),
        (
            None,
            _research(catalog.DEFAULT_CIPHER),
            Failure(NOTHING_FOUND, (CANT_TELL, ENCRYPTED_HINT, KEY_HINT, RESEARCH_HINT), True),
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


@pytest.mark.parametrize(
    ("state", "status", "ready"),
    [
        (WITH_KEY, Status(StatusKind.NEXT, OPEN_YOUR_KEY), False),
        (
            RevealState(has_file=True, uses_key=True, has_key_file=True),
            Status(StatusKind.NEXT, ENTER_KEY_PHRASE),
            False,
        ),
        (
            RevealState(has_file=True, uses_key=True, has_key_file=True, has_passphrase=True),
            Status(StatusKind.READY, READY),
            True,
        ),
        (
            RevealState(has_file=True, uses_key=True, has_key_file=True, is_unlocked=True),
            Status(StatusKind.READY, READY),
            True,
        ),
        (
            RevealState(uses_key=True, has_key_file=True, is_unlocked=True),
            Status(StatusKind.NEXT, CHOOSE_FILE),  # the file comes first
            False,
        ),
        (RevealState(has_file=True), Status(StatusKind.READY, READY), True),  # no password
    ],
    ids=["no-key", "no-passphrase", "passphrase", "unlocked", "no-file", "password"],
)
def test_the_private_key_asks_for_its_file_then_its_passphrase(
    state: RevealState, status: Status, ready: bool
) -> None:
    assert reveal_status(state) == status
    assert is_ready(state) is ready


def test_the_key_wordings_are_the_designs() -> None:
    assert OPEN_YOUR_KEY == "Open your private key"
    assert ENTER_KEY_PHRASE == "Enter the passphrase of your private key"
    assert KEY_HINT == "Hidden for your key? Choose My private key above."
    assert KEY_CANT_TELL == (
        "It may be hidden for another key or with a password, changed after hiding, or hold "
        "nothing. CipherStitch can't tell which."
    )


@pytest.mark.parametrize(
    ("fingerprint", "research", "hints"),
    [
        (
            FINGERPRINT,
            None,
            (KEY_CANT_TELL, ASK_THE_SENDER.format(fingerprint=FINGERPRINT), STANDARD_HINT),
        ),
        (
            FINGERPRINT,
            _research(catalog.DEFAULT_CIPHER),
            (KEY_CANT_TELL, ASK_THE_SENDER.format(fingerprint=FINGERPRINT), RESEARCH_HINT),
        ),
        (None, None, (KEY_CANT_TELL, STANDARD_HINT)),  # dropped by a mode switch meanwhile
    ],
    ids=["standard", "research", "no-fingerprint"],
)
def test_nothing_found_for_a_key_names_its_fingerprint(
    fingerprint: str | None, research: ResearchReveal | None, hints: tuple[str, ...]
) -> None:
    shown = key_failure(KEY_NOT_FOUND, fingerprint, research)

    assert shown == Failure(NOTHING_FOR_KEY, hints, is_not_found=True)
    assert ASK_THE_SENDER.format(fingerprint=FINGERPRINT) == (
        "Ask the sender which fingerprint they used. Yours is 4F2A 9C1B 77D0 1E4C 88AB."
    )


def test_a_key_reveal_keeps_the_install_hint_and_a_damaged_payload_alone() -> None:
    missing = NoHiddenDataError(payload.KEY_NOT_FOUND_MESSAGE, "X needs the jpeg extra")

    assert key_failure(missing, FINGERPRINT, None).hints[:2] == (
        KEY_CANT_TELL,
        "X needs the jpeg extra.",
    )
    assert key_failure(NoHiddenDataError("Hidden data is truncated"), FINGERPRINT, None) == (
        Failure("Hidden data is truncated.")
    )


def test_a_key_that_didnt_unlock_names_its_file_alone() -> None:
    shown = unlock_failure("kit.cskey")

    assert shown == Failure(
        "Couldn't unlock kit.cskey. Wrong passphrase, or not a CipherStitch private key.",
        is_wrong_passphrase=True,
    )
    assert not shown.is_not_found
