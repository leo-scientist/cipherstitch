"""What the Hide page's footer says for each state, and its other texts (no window needed)."""

from dataclasses import replace

import pytest

from cipherstitch.catalog import CarrierKind
from cipherstitch.gui.pages.hide_status import (
    ADD_THEIR_KEY,
    CHOOSE_CARRIER,
    CHOOSE_PAYLOAD,
    CHOOSE_STRONGER,
    READY,
    TOO_BIG,
    TYPE_TWICE,
    HideState,
    Status,
    StatusKind,
    carrier_kinds,
    hide_status,
    is_ready,
    too_big,
    too_large,
)

READY_STATE = HideState(
    has_payload=True,
    carrier="harbour.png",
    has_password=True,
    is_confirmed=True,
    is_strong_enough=True,
)
FOR_A_KEY = HideState(has_payload=True, carrier="harbour.png", uses_key=True)
COMPRESSING = "Compressing harbour.png to JPEG to measure its capacity…"


@pytest.mark.parametrize(
    ("state", "status"),
    [
        (HideState(), Status(StatusKind.NEXT, CHOOSE_PAYLOAD)),
        (HideState(has_payload=True), Status(StatusKind.NEXT, CHOOSE_CARRIER)),
        (
            HideState(has_payload=True, carrier="harbour.png", is_over=True),
            Status(StatusKind.WARNING, TOO_BIG),
        ),
        (HideState(has_payload=True, carrier="harbour.png"), Status(StatusKind.NEXT, TYPE_TWICE)),
        (
            HideState(
                has_payload=True, carrier="harbour.png", has_password=True, is_strong_enough=True
            ),
            Status(StatusKind.NEXT, TYPE_TWICE),  # strong enough, not typed again
        ),
        (
            HideState(
                has_payload=True, carrier="harbour.png", has_password=True, is_confirmed=True
            ),
            Status(StatusKind.NEXT, CHOOSE_STRONGER),
        ),
        (READY_STATE, Status(StatusKind.READY, READY)),
        (
            HideState(has_payload=True, carrier="harbour.png", is_encrypted=False),
            Status(StatusKind.READY, READY),  # no password to type
        ),
        (
            HideState(carrier="harbour.png", is_compressing=True),
            Status(StatusKind.BUSY, COMPRESSING),
        ),
        (
            HideState(carrier="harbour.png", reason="Whitespace padding needs the documents extra"),
            Status(StatusKind.WARNING, "Whitespace padding needs the documents extra"),
        ),
        (
            HideState(reason="Can't read secret.txt: a folder"),
            Status(StatusKind.WARNING, "Can't read secret.txt: a folder"),  # before the payload
        ),
        (
            HideState(carrier="harbour.png", is_compressing=True, reason="Off"),
            Status(StatusKind.BUSY, COMPRESSING),  # the compression says why once done
        ),
        (
            HideState(has_payload=True, saved="harbour-2.png", is_over=True),
            Status(StatusKind.DONE, "Saved as harbour-2.png"),
        ),
        (FOR_A_KEY, Status(StatusKind.NEXT, ADD_THEIR_KEY)),
        (
            replace(FOR_A_KEY, has_password=True),  # a password typed on the other side
            Status(StatusKind.NEXT, ADD_THEIR_KEY),
        ),
        (replace(FOR_A_KEY, recipient="4F2A 9C1B…"), Status(StatusKind.READY, READY)),
        (replace(FOR_A_KEY, is_over=True), Status(StatusKind.WARNING, TOO_BIG)),
    ],
    ids=[
        "no-payload",
        "no-carrier",
        "over",
        "no-password",
        "not-repeated",
        "weak",
        "ready",
        "plain",
        "compressing",
        "reason",
        "payload-gone",
        "compressing-first",
        "done",
        "no-key",
        "no-key-a-password-elsewhere",
        "key-ready",
        "key-over",
    ],
)
def test_the_status_names_the_next_thing_to_do(state: HideState, status: Status) -> None:
    assert hide_status(state) == status
    assert is_ready(state) is (status.kind is StatusKind.READY)


def test_a_weak_password_asks_for_a_stronger_one_before_the_repeat() -> None:
    state = HideState(
        has_payload=True,
        carrier="harbour.png",
        has_password=True,
        is_confirmed=False,
        is_strong_enough=False,
    )

    assert hide_status(state) == Status(StatusKind.NEXT, CHOOSE_STRONGER)


def test_a_hide_for_a_public_key_says_whom_it_was_for() -> None:
    state = replace(FOR_A_KEY, recipient="4F2A 9C1B…", saved="harbour-2.png")

    assert hide_status(state) == Status(StatusKind.DONE, "Hidden for 4F2A 9C1B… · harbour-2.png")
    assert hide_status(replace(state, is_encrypted=False, uses_key=False)).text == (
        "Saved as harbour-2.png"
    )
    assert is_ready(state)  # hiding again is one click


def test_hide_can_run_only_when_ready() -> None:
    assert is_ready(READY_STATE)

    for blocked in (
        replace(READY_STATE, is_compressing=True),
        replace(READY_STATE, reason="Off in Standard mode"),
        replace(READY_STATE, is_over=True),
        replace(READY_STATE, carrier=None),
        replace(READY_STATE, is_confirmed=False),
        replace(READY_STATE, has_payload=False),
    ):
        assert not is_ready(blocked)

    assert is_ready(replace(READY_STATE, saved="harbour-2.png"))  # hiding again is one click


@pytest.mark.parametrize(
    ("kinds", "text"),
    [
        ((CarrierKind.IMAGE, CarrierKind.AUDIO), "Photo or audio"),
        (tuple(CarrierKind), "Photo, audio, PDF, DOCX or text"),
        ((CarrierKind.TEXT,), "Text"),
    ],
)
def test_the_carrier_step_names_the_kinds_the_mode_takes(
    kinds: tuple[CarrierKind, ...], text: str
) -> None:
    assert carrier_kinds(kinds) == text


def test_a_payload_too_large_is_advised_on_in_each_mode() -> None:
    assert too_big(CarrierKind.IMAGE, 32_256) == (
        "Too big to hide safely in this photo. Keep it under 31.5 KiB, or choose a larger photo."
    )
    assert too_big(CarrierKind.AUDIO, 900) == (
        "Too big to hide safely in this file. Keep it under 900 B, or choose a larger file."
    )
    assert too_large(1536) == "Payload is 1.5 KiB too large for this carrier"
