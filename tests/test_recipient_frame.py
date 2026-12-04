"""Recipient frames (docs/format.md#recipient-frames): hidden for a public key, revealed with
its private key, with no password and no Argon2id."""

import hashlib
import hmac
import os
from pathlib import Path
from typing import NoReturn

import numpy as np
import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cipherstitch import ciphers, container, kdf, methods, payload
from cipherstitch.catalog import CipherId, CipherKey, MethodId
from cipherstitch.container import Candidate, Revealed, Step, UnitOrder
from cipherstitch.errors import (
    CapacityError,
    CipherStitchError,
    NoHiddenDataError,
    NotAvailableError,
)
from cipherstitch.methods import feistel
from cipherstitch.methods.stream import StreamChannel
from cipherstitch.payload import HiddenFile
from cipherstitch.recipients import curve25519, frame, kems
from cipherstitch.recipients.frame import KeyExchange
from cipherstitch.recipients.keys import Kind, PrivateKey

from .conftest import skip_unless_installed, skip_unless_method_installed, use_extensions
from .test_container import RECIPIENT_SEED, RECIPIENT_VECTORS, VECTOR_FILE, ByteUnits
from .test_prefix_sizes import CARRIERS

FILE = HiddenFile("letter.txt", b"for your eyes only " * 20)
KEY = PrivateKey(Kind.CLASSICAL, RECIPIENT_SEED)
OTHER_KEY = PrivateKey(Kind.CLASSICAL, bytes(range(1, 33)))
PASSWORD = "quiet harbour 47 lanterns"  # noqa: S105
STREAM = (Candidate(MethodId.OBJECT_STREAM, UnitOrder.PUBLIC),)
ENCRYPTING = [cipher_id for cipher_id in CipherId if cipher_id != CipherId.NONE]
ROUND_TRIP_METHODS = [
    MethodId.LSB,
    MethodId.DCT,
    MethodId.AUDIO_LSB,
    MethodId.ZERO_WIDTH,
    MethodId.OBJECT_STREAM,
    MethodId.LSB_REPLACEMENT,
]


# The reference Elligator 2 decode of docs/format.md#recipient-frames.
_P = 2**255 - 19
_A = 486662
_Z = 2


@pytest.fixture(autouse=True)
def no_install_hints(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without an optional cipher's extra (core-only), a failed reveal names how to install it
    after the message. These tests compare the messages themselves."""
    monkeypatch.setattr(ciphers, "missing_hint", lambda: None)


class _Memory(StreamChannel[bytes]):
    def __init__(self, stored: bytes = b"", limit: int = 4096) -> None:
        super().__init__(limit)
        self._data = stored

    def _read_stream(self) -> bytes:
        return self._data

    def _written(self, stream: bytes) -> bytes:
        return stream


class _BareChannel:
    """A channel of the bare protocol, with no read_prefix: its stream starts with ``data``."""

    def __init__(self, data: bytes = bytes(512)) -> None:
        self._data = data

    def capacity(self, prefix_size: int) -> int:
        return len(self._data) - prefix_size

    def stored_limit(self, prefix_size: int) -> int:
        return self.capacity(prefix_size)

    def read(self, prefix_size: int, size: int, seed: bytes | None) -> bytes:
        return self._data[prefix_size : prefix_size + size]

    def write(self, prefix: bytes, body: bytes, seed: bytes | None) -> bytes:
        return prefix + body


def _embedding(method: MethodId) -> methods.Embedding:
    embedding = methods.get(method)

    if embedding is None:
        raise LookupError(method)

    return embedding


def _stored(cipher_id: CipherKey = CipherId.AES_GCM) -> bytes:
    """A recipient frame of FILE for KEY in a stream channel."""
    return container.hide(
        _Memory(),
        FILE,
        method=MethodId.OBJECT_STREAM,
        cipher_id=cipher_id,
        order=UnitOrder.PUBLIC,
        recipient=KEY.public_key(),
    )


def _password_stored() -> bytes:
    return container.hide(
        _Memory(),
        FILE,
        method=MethodId.OBJECT_STREAM,
        cipher_id=CipherId.AES_GCM,
        password=PASSWORD,
        order=UnitOrder.PUBLIC,
    )


def _not_found(
    stored: bytes, password: str | None = None, private_key: PrivateKey | None = KEY
) -> str:
    """The message of the reveal that finds nothing in ``stored``."""
    with pytest.raises(NoHiddenDataError) as found:
        container.reveal([(_Memory(stored), STREAM)], password, private_key=private_key)

    return str(found.value)


CASES = [
    (method, candidate.order)
    for method in ROUND_TRIP_METHODS
    for candidate in _embedding(method).candidates()
]


@pytest.mark.parametrize(
    ("method", "order"), CASES, ids=[f"{method}-{order}" for method, order in CASES]
)
def test_a_recipient_frame_round_trips_through_real_carriers(
    tmp_path: Path, method: MethodId, order: UnitOrder
) -> None:
    skip_unless_method_installed(method)
    embedding = _embedding(method)
    name, write_cover = CARRIERS[method]
    cover = tmp_path / name
    write_cover(cover)
    output = tmp_path / f"embedded{embedding.output_suffixes(cover)[0]}"
    container.hide(
        embedding.open(cover, methods.STANDARD),
        FILE,
        method=method,
        cipher_id=CipherId.AES_GCM,
        order=embedding.body_order(order, encrypted=True),
        recipient=KEY.public_key(),
    ).save(output)
    groups = [(embedding.open(output, methods.STANDARD), embedding.candidates())]

    assert container.reveal(groups, private_key=KEY) == Revealed(
        FILE, method, CipherId.AES_GCM, KeyExchange.CLASSICAL
    )

    for password, private_key in ((None, OTHER_KEY), (PASSWORD, None), (None, None)):
        with pytest.raises(NoHiddenDataError, match=f"^{payload.NOT_FOUND_MESSAGE}$"):
            container.reveal(groups, password, private_key=private_key)


@pytest.mark.parametrize("cipher_id", ENCRYPTING)
@pytest.mark.parametrize("order", [UnitOrder.KEYED, UnitOrder.PUBLIC, UnitOrder.SEQUENTIAL])
def test_every_cipher_and_order_reveals(cipher_id: CipherId, order: UnitOrder) -> None:
    skip_unless_installed(cipher_id)
    cipher = ciphers.get(cipher_id)
    record = payload.pack_record(FILE)
    size = frame.PREFIX_SIZE + cipher.sealed_size(7) + cipher.sealed_size(len(record))
    stored = container.hide(
        ByteUnits(os.urandom(size + 64)),
        FILE,
        method=MethodId.ZERO_WIDTH,
        cipher_id=cipher_id,
        order=order,
        recipient=KEY.public_key(),
    )
    every = tuple(Candidate(MethodId.ZERO_WIDTH, each) for each in UnitOrder)

    assert container.reveal([(ByteUnits(stored), every)], private_key=KEY) == Revealed(
        FILE, MethodId.ZERO_WIDTH, cipher_id, KeyExchange.CLASSICAL
    )


def _hkdf(key: bytes, info: bytes) -> bytes:
    """32 bytes of HKDF-SHA256 with no salt."""
    prk = hmac.new(bytes(32), key, hashlib.sha256).digest()

    return hmac.new(prk, info + bytes([1]), hashlib.sha256).digest()


def test_the_public_vector_follows_the_documented_key_schedule() -> None:
    """Rebuilt from docs/format.md with the standard library, X25519 and AES-GCM alone."""
    stored = bytes.fromhex(RECIPIENT_VECTORS[CipherId.AES_GCM, UnitOrder.PUBLIC])
    prefix, body = stored[:32], stored[32:]
    seed_key = _hkdf(RECIPIENT_SEED, b"cipherstitch private key x25519")
    private = X25519PrivateKey.from_private_bytes(seed_key)
    recipient = private.public_key().public_bytes_raw()
    ephemeral = _elligator_u(prefix)
    dh = private.exchange(X25519PublicKey.from_public_bytes(ephemeral))
    suite = b"KEM" + bytes([0, 0x20])
    prk = hmac.new(b"", b"HPKE-v1" + suite + b"eae_prk" + dh, hashlib.sha256).digest()
    info = bytes([0, 32]) + b"HPKE-v1" + suite + b"shared_secret" + ephemeral + recipient
    shared = hmac.new(prk, info + bytes([1]), hashlib.sha256).digest()
    master = _hkdf(shared, b"cipherstitch recipient x25519")
    key = AESGCM(_hkdf(master, b"aes-256-gcm"))
    header = key.decrypt(bytes(12), body[:23], None)
    record = key.decrypt((1).to_bytes(12, "big"), body[23:], None)

    name_size = int.from_bytes(record[:2], "big")

    assert header == bytes([1, 1, 9]) + len(record).to_bytes(4, "big")
    assert record[2 : 2 + name_size].decode() == VECTOR_FILE.name
    assert record[2 + name_size :] == VECTOR_FILE.data


def _elligator_u(representative: bytes) -> bytes:
    """``enc``: the top two bits cleared, then the u-coordinate of RFC 9380's
    ``map_to_curve_elligator2`` for Curve25519 (J = A, K = 1, Z = 2), little-endian."""
    r = int.from_bytes(representative, "little") & ((1 << 254) - 1)
    x1 = -_A * pow(1 + _Z * r * r, _P - 2, _P) % _P
    gx1 = (x1**3 + _A * x1 * x1 + x1) % _P
    is_square = pow(gx1, (_P - 1) // 2, _P) in (0, 1)
    u = x1 if is_square else (-x1 - _A) % _P

    return u.to_bytes(32, "little")


def test_the_keyed_vector_is_in_the_documented_order() -> None:
    """The body's position i is unit 32 + π(i), π keyed by HKDF(secret ‖ enc ‖ pkR)."""
    stored = bytes.fromhex(RECIPIENT_VECTORS[CipherId.AES_GCM, UnitOrder.KEYED])
    exchange = KEY.x25519()
    ephemeral = _elligator_u(stored[:32])
    secret = exchange.exchange(X25519PublicKey.from_public_bytes(ephemeral))
    recipient = exchange.public_key().public_bytes_raw()
    order_seed = _hkdf(secret + ephemeral + recipient, b"cipherstitch recipient order")
    count = len(stored) - 32
    positions = feistel.Permutation(order_seed, count).at(np.arange(count))
    body = bytes(stored[32 + position] for position in positions)
    in_sequence = (Candidate(MethodId.ZERO_WIDTH, UnitOrder.PUBLIC),)
    revealed = container.reveal([(_Memory(stored[:32] + body), in_sequence)], private_key=KEY)

    assert revealed == Revealed(
        VECTOR_FILE, MethodId.ZERO_WIDTH, CipherId.AES_GCM, KeyExchange.CLASSICAL
    )


def test_each_hide_draws_a_fresh_exchange() -> None:
    first, second = _stored(), _stored()

    assert first[:32] != second[:32]
    assert first[:32] != KEY.public_key().key
    assert FILE.name.encode() not in first


def test_a_wrong_key_finds_what_a_clean_carrier_gives() -> None:
    clean = os.urandom(len(_stored()))

    assert _not_found(_stored(), private_key=OTHER_KEY) == _not_found(clean)
    assert _not_found(_stored(), private_key=OTHER_KEY) == payload.NOT_FOUND_MESSAGE


def test_a_password_never_opens_a_recipient_frame_nor_a_key_a_password_frame() -> None:
    assert _not_found(_stored(), PASSWORD, private_key=None) == payload.NOT_FOUND_MESSAGE
    assert _not_found(_password_stored()) == payload.NOT_FOUND_MESSAGE


@pytest.mark.parametrize("is_recipient_frame", [True, False])
def test_a_password_and_a_key_together_open_either_frame(*, is_recipient_frame: bool) -> None:
    stored = _stored() if is_recipient_frame else _password_stored()
    revealed = container.reveal([(_Memory(stored), STREAM)], PASSWORD, private_key=KEY)
    kind = KeyExchange.CLASSICAL if is_recipient_frame else None

    assert revealed == Revealed(FILE, MethodId.OBJECT_STREAM, CipherId.AES_GCM, kind)


def test_a_key_alone_costs_no_key_derivation(monkeypatch: pytest.MonkeyPatch) -> None:
    """Standard's order: plain frames, the password's (none given), then the key's."""
    derivations: list[bytes] = []
    master_key = kdf.master_key

    def counted(
        password: str, salt: bytes, profile: kdf.Profile | None, keyfile_key: bytes | None
    ) -> bytes:
        derivations.append(salt)

        return master_key(password, salt, profile, keyfile_key)

    monkeypatch.setattr(kdf, "master_key", counted)
    stored = _stored()
    groups = [(_Memory(os.urandom(300)), STREAM), (_Memory(stored), STREAM)]

    assert container.reveal(groups, private_key=KEY).key_exchange is KeyExchange.CLASSICAL
    assert derivations == []

    container.reveal(groups, PASSWORD, private_key=KEY)

    assert len(derivations) == 2  # the password's, one per group, before the key's


def test_the_steps_are_the_ones_announced() -> None:
    hidden: list[Step] = []
    stored = container.hide(
        _Memory(),
        FILE,
        method=MethodId.OBJECT_STREAM,
        cipher_id=CipherId.AES_GCM,
        order=UnitOrder.PUBLIC,
        on_step=hidden.append,
        recipient=KEY.public_key(),
    )
    with_key: list[Step] = []
    with_both: list[Step] = []
    container.reveal([(_Memory(stored), STREAM)], None, with_key.append, private_key=KEY)
    container.reveal([(_Memory(stored), STREAM)], PASSWORD, with_both.append, private_key=KEY)

    assert tuple(hidden) == (Step.ENCRYPT, Step.EMBED)
    assert tuple(hidden) == container.hide_steps(encrypted=True, key_exchange=KeyExchange.CLASSICAL)
    assert tuple(with_key) == (Step.LOCATE, Step.DECRYPT)
    assert tuple(with_key) == container.reveal_steps(encrypted=False, has_private_key=True)
    assert tuple(with_both) == container.reveal_steps(encrypted=True, has_private_key=True)
    assert container.hide_steps(encrypted=True) == (Step.DERIVE_KEY, Step.ENCRYPT, Step.EMBED)
    assert container.reveal_steps(encrypted=False) == (Step.LOCATE,)


def test_research_tries_only_its_cipher() -> None:
    stored = _stored()
    groups = [(_Memory(stored), STREAM)]

    assert container.reveal(groups, cipher_id=CipherId.AES_GCM, private_key=KEY).file == FILE

    for cipher_id in (CipherId.CHACHA20, CipherId.NONE):
        with pytest.raises(NoHiddenDataError):
            container.reveal(groups, cipher_id=cipher_id, private_key=KEY)


def test_an_extension_cipher_seals_a_recipient_frame(monkeypatch: pytest.MonkeyPatch) -> None:
    use_extensions(monkeypatch, "working")
    stored = _stored(cipher_id="chacha-copy")
    groups = [(_Memory(stored), STREAM)]
    revealed = container.reveal(groups, cipher_id="chacha-copy", private_key=KEY)

    assert revealed == Revealed(FILE, MethodId.OBJECT_STREAM, "chacha-copy", KeyExchange.CLASSICAL)


def _small_order_prefixes() -> list[bytes]:
    """Representatives of the points of small order that have one, and 32 zero bytes."""
    prefixes = [bytes(32)]  # r = 0 maps to (0, 0)

    for point in curve25519._TORSION[1:]:
        assert point is not None

        for is_even in (False, True):
            r = curve25519._representative(point[0], is_even=is_even)

            if r is not None:
                prefixes.append(r.to_bytes(32, "little"))

    return prefixes


def test_a_prefix_that_gives_no_exchange_is_no_payload() -> None:
    body = _stored()[32:]
    prefixes = _small_order_prefixes()

    assert len(prefixes) > 2

    for prefix in prefixes:
        assert frame.from_prefix(prefix, KEY.x25519()) is None
        assert _not_found(prefix + body) == payload.NOT_FOUND_MESSAGE


@pytest.mark.parametrize(
    "stored",
    [b"", os.urandom(20), os.urandom(31), os.urandom(40), os.urandom(2000)],
    ids=["empty", "shorter-than-a-salt", "shorter-than-the-prefix", "no-room", "noise"],
)
def test_short_or_random_carriers_are_no_payload(stored: bytes) -> None:
    assert _not_found(stored) == payload.NOT_FOUND_MESSAGE


def test_garbage_after_the_prefix_is_no_payload() -> None:
    stored = _stored()

    assert _not_found(stored[:32] + os.urandom(200)) == payload.NOT_FOUND_MESSAGE


@pytest.mark.parametrize("cipher_id", ENCRYPTING)
def test_a_recipient_frame_that_lost_its_end_is_truncated(cipher_id: CipherId) -> None:
    skip_unless_installed(cipher_id)
    stored = _stored(cipher_id=cipher_id)
    header_size = ciphers.get(cipher_id).sealed_size(7)
    left = stored[: frame.PREFIX_SIZE + header_size + 30]

    with pytest.raises(NoHiddenDataError, match=r"^Hidden data is truncated$"):
        container.reveal([(_Memory(left), STREAM)], cipher_id=cipher_id, private_key=KEY)


def test_a_record_modified_after_hiding_is_no_payload() -> None:
    stored = bytearray(_stored())
    stored[-1] ^= 1

    assert _not_found(bytes(stored)) == payload.NOT_FOUND_MESSAGE


def test_a_channel_that_reads_no_long_prefix_holds_no_recipient_frame() -> None:
    channel = _BareChannel(_stored())

    with pytest.raises(NoHiddenDataError):
        container.reveal([(channel, STREAM)], private_key=KEY)

    with pytest.raises(NotAvailableError, match="holds no 32-byte prefix"):
        container.hide(
            _BareChannel(),
            FILE,
            method=MethodId.OBJECT_STREAM,
            cipher_id=CipherId.AES_GCM,
            order=UnitOrder.PUBLIC,
            recipient=KEY.public_key(),
        )


@pytest.mark.parametrize(
    ("cipher_id", "password", "keyfile_key", "message"),
    [
        (CipherId.NONE, None, None, container.RECIPIENT_NEEDS_A_CIPHER),
        (CipherId.AES_GCM, PASSWORD, None, container.NOT_BOTH_KEYS),
        (CipherId.AES_GCM, None, bytes(32), container.RECIPIENT_TAKES_NO_KEYFILE),
    ],
    ids=["no-cipher", "password", "keyfile"],
)
def test_a_recipient_frame_takes_a_cipher_and_nothing_else(
    cipher_id: CipherId, password: str | None, keyfile_key: bytes | None, message: str
) -> None:
    with pytest.raises(CipherStitchError, match=f"^{message}$"):
        container.hide(
            _Memory(),
            FILE,
            method=MethodId.OBJECT_STREAM,
            cipher_id=cipher_id,
            password=password,
            order=UnitOrder.PUBLIC,
            keyfile_key=keyfile_key,
            recipient=KEY.public_key(),
        )

    with pytest.raises(CipherStitchError, match=f"^{container.RECIPIENT_NEEDS_A_CIPHER}$"):
        container.framing_size(_Memory(), FILE.name, CipherId.NONE, KeyExchange.CLASSICAL)


# A trellis, a slot and a stream channel, and the method each one hides with.
KINDS = {"trellis": MethodId.LSB, "slots": MethodId.ZERO_WIDTH, "stream": MethodId.OBJECT_STREAM}


def _channel(tmp_path: Path, kind: str) -> container.Channel[object]:
    if kind == "stream":
        return _Memory()

    method = KINDS[kind]
    cover_name, write_cover = CARRIERS[method]
    cover = tmp_path / cover_name
    write_cover(cover)

    return _embedding(method).open(cover, methods.STANDARD)


@pytest.mark.parametrize("cipher_id", [CipherId.AES_GCM, CipherId.AES_CBC_HMAC])
def test_a_recipient_frame_takes_16_bytes_more_on_every_channel(
    tmp_path: Path, cipher_id: CipherId
) -> None:
    """In a trellis channel the 32-byte prefix goes into the lead, which the capacity leaves
    out, but the lead's changes count as the body's do."""
    for kind in KINDS:
        channel = _channel(tmp_path, kind)
        password = container.framing_size(channel, FILE.name, cipher_id)
        recipient = container.framing_size(channel, FILE.name, cipher_id, KeyExchange.CLASSICAL)

        assert recipient == password + container.RECIPIENT_EXTRA_SIZE, kind

    assert container.RECIPIENT_EXTRA_SIZE == 16


@pytest.mark.parametrize("size", [20, 40, 70, 400])
def test_the_extra_16_bytes_count_when_nothing_fits_too(size: int) -> None:
    channel = _Memory(limit=size)
    password = container.framing_size(channel, FILE.name, CipherId.AES_GCM)
    recipient = container.framing_size(channel, FILE.name, CipherId.AES_GCM, KeyExchange.CLASSICAL)

    assert recipient == password + 16


@pytest.mark.parametrize("kind", list(KINDS))
def test_max_data_size_is_exact_for_a_recipient_frame(tmp_path: Path, kind: str) -> None:
    channel = _channel(tmp_path, kind)
    limit = container.max_data_size(channel, FILE.name, CipherId.AES_GCM, KeyExchange.CLASSICAL)

    def hide(size: int) -> object:
        return container.hide(
            channel,
            HiddenFile(FILE.name, bytes(size)),
            method=KINDS[kind],
            cipher_id=CipherId.AES_GCM,
            order=UnitOrder.KEYED,
            recipient=KEY.public_key(),
        )

    hide(limit)

    with pytest.raises(CapacityError):
        hide(limit + 1)


def test_a_password_alone_never_takes_the_key_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The other way round from test_a_key_alone_costs_no_key_derivation: a reveal with a
    password and no private key reads no 32-byte prefix and runs no exchange."""

    def refuse(*_args: object) -> NoReturn:
        raise AssertionError("the private key's path ran")

    monkeypatch.setattr(container, "read_prefix", refuse)
    monkeypatch.setattr(frame, "from_prefix", refuse)
    monkeypatch.setattr(kems, "exchange_from", refuse)
    found = container.reveal([(_Memory(_password_stored()), STREAM)], PASSWORD)
    clean = [
        (_Memory(os.urandom(300)), STREAM),
        (_channel(tmp_path, "trellis"), _embedding(MethodId.LSB).candidates()),
    ]

    assert found == Revealed(FILE, MethodId.OBJECT_STREAM, CipherId.AES_GCM)

    with pytest.raises(NoHiddenDataError):
        container.reveal(clean, PASSWORD)
