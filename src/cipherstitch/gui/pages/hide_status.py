"""What the Hide page says about its state, worked out from the state alone so that every
case can be tested without a window: the footer's status, which always names the next thing
to do, whether Hide can run, the carrier step's note and the advice for a payload too large."""

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from cipherstitch.catalog import CarrierKind
from cipherstitch.sizes import format_size

CHOOSE_PAYLOAD = "Choose what to hide"
CHOOSE_CARRIER = "Choose a file to hide it in"
TOO_BIG = "Too big for this carrier"
CHOOSE_STRONGER = "Choose a stronger password"
TYPE_TWICE = "Enter the password twice"
ADD_THEIR_KEY = "Add their public key"
READY = "Ready"
# How the carrier step names each kind of carrier the mode takes ("Photo or audio").
_KIND_NAMES = {
    CarrierKind.IMAGE: "photo",
    CarrierKind.AUDIO: "audio",
    CarrierKind.DOCUMENT: "PDF, DOCX",
    CarrierKind.TEXT: "text",
}


class StatusKind(StrEnum):
    """The footer's kinds of status (``Footer.set_status``), and work under way."""

    NEXT = "next"
    BUSY = "busy"
    WARNING = "warning"
    ERROR = "error"
    READY = "ready"
    DONE = "done"


@dataclass(frozen=True, slots=True)
class Status:
    kind: StatusKind
    text: str


@dataclass(frozen=True, slots=True)
class HideState:
    """What the page's status depends on. ``reason`` says why the choices can't run (the
    service's reason, a file gone since it was chosen); ``saved`` names the file the last
    hide wrote, until the form changes, and with ``recipient`` whom it was hidden for."""

    has_payload: bool = False
    carrier: str | None = None  # the carrier file's name
    is_compressing: bool = False  # the carrier is being compressed to measure its capacity
    reason: str | None = None
    is_over: bool = False  # more than the carrier holds, or than Standard mode allows
    is_encrypted: bool = True
    has_password: bool = False
    is_confirmed: bool = False
    is_strong_enough: bool = False
    uses_key: bool = False  # encrypting for one person's public key instead of a password
    recipient: str | None = None  # their key's short fingerprint, once it is in
    saved: str | None = None


def is_secret_ready(state: HideState) -> bool:
    """No encryption, their public key, or a password strong enough and typed twice."""
    if not state.is_encrypted:
        return True

    if state.uses_key:
        return state.recipient is not None

    return state.has_password and state.is_confirmed and state.is_strong_enough


def is_ready(state: HideState) -> bool:
    """Whether Hide can run."""
    return (
        not state.is_compressing
        and state.reason is None
        and state.has_payload
        and state.carrier is not None
        and not state.is_over
        and is_secret_ready(state)
    )


def hide_status(state: HideState) -> Status:
    """The footer's status: what the last hide saved, the work under way, why the choices
    can't run, or the next thing to do."""
    if state.saved is not None and state.uses_key and state.recipient is not None:
        return Status(StatusKind.DONE, f"Hidden for {state.recipient} · {state.saved}")

    if state.saved is not None:
        return Status(StatusKind.DONE, f"Saved as {state.saved}")

    if state.is_compressing and state.carrier is not None:
        text = f"Compressing {state.carrier} to JPEG to measure its capacity…"

        return Status(StatusKind.BUSY, text)

    if state.reason is not None:
        return Status(StatusKind.WARNING, state.reason)

    if not state.has_payload:
        return Status(StatusKind.NEXT, CHOOSE_PAYLOAD)

    if state.carrier is None:
        return Status(StatusKind.NEXT, CHOOSE_CARRIER)

    if state.is_over:
        return Status(StatusKind.WARNING, TOO_BIG)

    if state.is_encrypted and state.uses_key and state.recipient is None:
        return Status(StatusKind.NEXT, ADD_THEIR_KEY)

    if state.is_encrypted and state.has_password and not state.is_strong_enough:
        return Status(StatusKind.NEXT, CHOOSE_STRONGER)

    if not is_secret_ready(state):
        return Status(StatusKind.NEXT, TYPE_TWICE)

    return Status(StatusKind.READY, READY)


def carrier_kinds(kinds: Sequence[CarrierKind]) -> str:
    """E.g. ``Photo or audio``, ``Photo, audio, PDF, DOCX or text``."""
    names = [_KIND_NAMES[kind] for kind in kinds]
    listed = names[0] if len(names) == 1 else f"{', '.join(names[:-1])} or {names[-1]}"

    return listed[:1].upper() + listed[1:]


def too_big(kind: CarrierKind, limit: int) -> str:
    """Standard mode's advice for a payload over the advised size."""
    carrier = "photo" if kind is CarrierKind.IMAGE else "file"

    return (
        f"Too big to hide safely in this {carrier}. Keep it under {format_size(limit)}, or "
        f"choose a larger {carrier}."
    )


def too_large(excess: int) -> str:
    """Research mode's advice for a payload over the capacity."""
    return f"Payload is {format_size(excess)} too large for this carrier"
