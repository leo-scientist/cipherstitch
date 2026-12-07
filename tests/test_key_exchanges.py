"""The key exchange of a hide for a public key by mode, key and choice (public-key plan D5,
D6), its refusals and the notes the front ends show."""

import pytest
from cryptography.hazmat.backends.openssl.backend import backend

from cipherstitch import key_exchanges, standard
from cipherstitch.key_exchanges import (
    CLASSICAL_KEY,
    CLASSICAL_KEY_NOTE,
    CLASSICAL_PART_NOTE,
    HYBRID_NOTE,
    NEEDS_A_PUBLIC_KEY,
    POST_QUANTUM_UNAVAILABLE,
    STANDARD_NOTE,
)
from cipherstitch.recipients import kems
from cipherstitch.recipients.frame import KeyExchange
from cipherstitch.recipients.keys import Kind, PrivateKey, PublicKey

CLASSICAL_KEY_PAIR = PrivateKey(Kind.CLASSICAL, bytes(range(32)))
PQ_READY_KEY_PAIR = PrivateKey(Kind.POST_QUANTUM, bytes(range(32)))
CLASSICAL = KeyExchange.CLASSICAL
POST_QUANTUM = KeyExchange.POST_QUANTUM


@pytest.fixture(scope="module")
def keys() -> dict[Kind, PublicKey]:
    return {
        Kind.CLASSICAL: CLASSICAL_KEY_PAIR.public_key(),
        Kind.POST_QUANTUM: PQ_READY_KEY_PAIR.public_key(),
    }


@pytest.fixture
def no_mlkem(monkeypatch: pytest.MonkeyPatch) -> None:
    """A cryptography package built against an OpenSSL older than 3.5."""
    monkeypatch.setattr(backend, "mlkem_supported", lambda: False)


# Every case: mode, key, choice, then the key exchange, the refusal and the note.
CASES = [
    (False, Kind.CLASSICAL, None, CLASSICAL, None, None),
    (False, Kind.CLASSICAL, False, CLASSICAL, None, None),
    (False, Kind.CLASSICAL, True, CLASSICAL, standard.POST_QUANTUM_OFF, None),
    (False, Kind.POST_QUANTUM, None, CLASSICAL, None, STANDARD_NOTE),
    (False, Kind.POST_QUANTUM, False, CLASSICAL, None, STANDARD_NOTE),
    (False, Kind.POST_QUANTUM, True, CLASSICAL, standard.POST_QUANTUM_OFF, STANDARD_NOTE),
    (True, Kind.CLASSICAL, None, CLASSICAL, None, CLASSICAL_KEY_NOTE),
    (True, Kind.CLASSICAL, False, CLASSICAL, None, CLASSICAL_KEY_NOTE),
    (True, Kind.CLASSICAL, True, POST_QUANTUM, CLASSICAL_KEY, CLASSICAL_KEY_NOTE),
    (True, Kind.POST_QUANTUM, None, POST_QUANTUM, None, HYBRID_NOTE),
    (True, Kind.POST_QUANTUM, False, CLASSICAL, None, CLASSICAL_PART_NOTE),
    (True, Kind.POST_QUANTUM, True, POST_QUANTUM, None, HYBRID_NOTE),
]


@pytest.mark.parametrize(
    ("is_research", "kind", "post_quantum", "exchange", "refusal", "note"),
    CASES,
    ids=[f"{'research' if c[0] else 'standard'}-{c[1].name}-{c[2]}" for c in CASES],
)
def test_every_mode_key_and_choice(
    keys: dict[Kind, PublicKey],
    is_research: bool,
    kind: Kind,
    post_quantum: bool | None,
    exchange: KeyExchange,
    refusal: str | None,
    note: str | None,
) -> None:
    """Standard mode is always classical and refuses post-quantum when asked. Research mode
    takes post-quantum for a PQ-ready key unless classical is chosen, and refuses it for a
    classical key."""
    recipient = keys[kind]

    assert (
        key_exchanges.resolved(recipient, is_research=is_research, post_quantum=post_quantum)
        is exchange
    )
    assert (
        key_exchanges.problem(recipient, is_research=is_research, post_quantum=post_quantum)
        == refusal
    )
    assert key_exchanges.note(recipient, is_research=is_research, post_quantum=post_quantum) == (
        note
    )


@pytest.mark.parametrize("is_research", [False, True])
def test_no_recipient_has_no_key_exchange_to_choose(is_research: bool) -> None:
    for post_quantum in (None, False, True):
        assert key_exchanges.resolved(None, is_research=is_research, post_quantum=post_quantum) is (
            None
        )
        assert key_exchanges.note(None, is_research=is_research, post_quantum=post_quantum) is None

    assert key_exchanges.problem(None, is_research=is_research, post_quantum=None) is None

    for post_quantum in (False, True):
        refusal = key_exchanges.problem(None, is_research=is_research, post_quantum=post_quantum)

        assert refusal == NEEDS_A_PUBLIC_KEY


def test_the_notes_count_what_each_key_exchange_adds() -> None:
    """Beyond a password frame: the 16 bytes of a wider prefix, and the 1252-byte ML-KEM
    ciphertext more for hybrid post-quantum."""
    assert key_exchanges.extra_size(CLASSICAL) == 16
    assert key_exchanges.extra_size(POST_QUANTUM) == 1268
    assert HYBRID_NOTE == (
        "Uses both parts of their PQ-ready key. Adds 1.2 KiB, built on IETF drafts."
    )
    assert CLASSICAL_PART_NOTE == "Uses only the classical part of their PQ-ready key. Adds 16 B."
    assert key_exchanges.NAMES == {CLASSICAL: "classical", POST_QUANTUM: "hybrid post-quantum"}


def test_post_quantum_keys_are_research_modes_and_need_mlkem(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert kems.is_mlkem_available()
    assert key_exchanges.post_quantum_reason(is_research=False) == standard.POST_QUANTUM_OFF
    assert key_exchanges.post_quantum_reason(is_research=True) is None

    monkeypatch.setattr(backend, "mlkem_supported", lambda: False)

    assert not kems.is_mlkem_available()
    assert key_exchanges.post_quantum_reason(is_research=False) == standard.POST_QUANTUM_OFF
    assert key_exchanges.post_quantum_reason(is_research=True) == POST_QUANTUM_UNAVAILABLE


@pytest.mark.usefixtures("no_mlkem")
def test_without_mlkem_only_post_quantum_is_refused(keys: dict[Kind, PublicKey]) -> None:
    """A PQ-ready key still parses and hides classically. Research mode's default for it is
    refused rather than turned classical behind the user's back."""
    pq_ready = keys[Kind.POST_QUANTUM]

    def refusal(key: PublicKey, *, is_research: bool, post_quantum: bool | None) -> str | None:
        return key_exchanges.problem(key, is_research=is_research, post_quantum=post_quantum)

    assert refusal(pq_ready, is_research=True, post_quantum=None) == POST_QUANTUM_UNAVAILABLE
    assert refusal(pq_ready, is_research=True, post_quantum=True) == POST_QUANTUM_UNAVAILABLE
    assert refusal(pq_ready, is_research=True, post_quantum=False) is None
    assert refusal(pq_ready, is_research=False, post_quantum=None) is None
    assert refusal(keys[Kind.CLASSICAL], is_research=True, post_quantum=None) is None
    assert refusal(keys[Kind.CLASSICAL], is_research=True, post_quantum=True) == CLASSICAL_KEY
