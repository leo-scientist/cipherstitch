"""Stream layouts of a hidden file, and trial reveal (docs/format.md)."""

import hashlib
import os
import struct
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import Enum, StrEnum, auto
from typing import Protocol, assert_never, runtime_checkable

from cipherstitch import catalog, ciphers, kdf, payload
from cipherstitch.catalog import CipherId, CipherKey, MethodId, MethodKey
from cipherstitch.ciphers.base import Cipher
from cipherstitch.errors import (
    CapacityError,
    CipherStitchError,
    DecryptionError,
    NoHiddenDataError,
    NotAvailableError,
)
from cipherstitch.payload import HiddenFile
from cipherstitch.recipients import frame as recipient_frame
from cipherstitch.recipients.frame import KeyExchange
from cipherstitch.recipients.keys import Kind, PrivateKey, PublicKey

MAGIC = b"CPST"
VERSION = 1
NONCE_SIZE = kdf.SALT_SIZE  # the plain prefix is as long as the encrypted one
_MASK_LABEL = b"cipherstitch plain frame"
_PLAIN = struct.Struct(">4sBBI")  # magic, version, method id, record length
_HEADER = struct.Struct(">BBBI")  # version, cipher id, method id, record length
_HEADER_COUNTER = 0
_RECORD_COUNTER = 1
# Asks a channel for its units in sequence. Empty, so that it can never key an order:
# feistel.Permutation refuses it.
SEQUENTIAL_SEED = b""
# A recipient frame's prefix is this much longer than a password frame's salt. These bytes
# count against the body's room on every channel, even where a trellis lead holds them
# outside the capacity: the lead's changes count as the body's do (docs/format.md#recipient-frames).
RECIPIENT_EXTRA_SIZE = recipient_frame.PREFIX_SIZE - kdf.SALT_SIZE

# Wire ids are part of the format: never renumber or reuse them. Id 2 is reserved. Built-ins
# take 1–127, extensions declare their own in 128–254 (docs/format.md#ids).
_METHOD_IDS = {
    MethodId.LSB: 1,
    MethodId.DCT: 3,
    MethodId.AUDIO_LSB: 4,
    MethodId.PHASE_CODING: 5,
    MethodId.ECHO_HIDING: 6,
    MethodId.OBJECT_STREAM: 7,
    MethodId.WHITESPACE: 8,
    MethodId.ZERO_WIDTH: 9,
    MethodId.LSB_REPLACEMENT: 10,
}
_CIPHER_IDS = {
    CipherId.AES_GCM: 1,
    CipherId.CHACHA20: 2,
    CipherId.XCHACHA20: 3,
    CipherId.AES_CBC_HMAC: 4,
    CipherId.FERNET: 5,
}
# An extension cipher's HKDF info, from its wire id: part of the format too.
_EXTENSION_KEY_INFO = "cipherstitch extension cipher {}"


def method_wire_id(method: MethodKey) -> int:
    """The id a plain frame and a sealed header store for ``method`` (docs/format.md#ids):
    from the built-ins' table, or else from the loaded extensions."""
    if catalog.is_builtin_method(method):
        return _METHOD_IDS[MethodId(method)]

    return _extension_method_wire_id(method)


def cipher_wire_id(cipher_id: CipherKey) -> int:
    """The id a sealed header stores for ``cipher_id`` (docs/format.md#ids), as
    :func:`method_wire_id`."""
    if catalog.is_builtin_cipher(cipher_id):
        return _CIPHER_IDS[CipherId(cipher_id)]

    return _extension_cipher_wire_id(cipher_id)


def cipher_key_info(cipher_id: CipherKey) -> str:
    """The HKDF info of ``cipher_id``'s key (docs/format.md#keys): a built-in's id, or an
    extension cipher's wire id, so renaming that cipher breaks nothing."""
    if catalog.is_builtin_cipher(cipher_id):
        return CipherId(cipher_id).value

    return _EXTENSION_KEY_INFO.format(_extension_cipher_wire_id(cipher_id))


def _extension_method_wire_id(method: MethodKey) -> int:
    from cipherstitch import extension_loader  # it builds on this module

    loaded = extension_loader.find_method(method)

    if loaded is None:
        raise NotAvailableError(f"Unknown method {method}")

    return loaded.wire_id


def _extension_cipher_wire_id(cipher_id: CipherKey) -> int:
    from cipherstitch import extension_loader  # it builds on this module

    loaded = extension_loader.find_cipher(cipher_id)

    if loaded is None:
        raise NotAvailableError(f"Unknown cipher {cipher_id}")

    return loaded.wire_id


class Capacity(Protocol):
    def capacity(self, prefix_size: int) -> int:
        """Body bytes that fit after a prefix of ``prefix_size`` bytes."""
        ...


class Channel[Output](Capacity, Protocol):
    """A carrier opened for one embedding method: it stores a prefix and a body. Every channel
    holds a prefix of up to :data:`NONCE_SIZE` bytes, read back as ``read(0, size, None)``. A
    longer one only a :class:`PrefixReader` holds (:func:`holds_prefix`)."""

    def stored_limit(self, prefix_size: int) -> int:
        """The most body bytes a write can have stored after a prefix of ``prefix_size``
        bytes. Reveal checks stored lengths against it: embedding may lower ``capacity``."""
        ...

    def read(self, prefix_size: int, size: int, seed: bytes | None) -> bytes:
        """Up to ``size`` body bytes, in the order derived from ``seed`` if one is given, in
        sequence for :data:`SEQUENTIAL_SEED`. Callers read at most the first 64 bytes (a
        post-quantum frame's first 1316), or the whole body: LSB channels need the body's
        length to read further."""
        ...

    def write(self, prefix: bytes, body: bytes, seed: bytes | None) -> Output:
        """The carrier with ``prefix`` and ``body`` stored (raises ``CapacityError``)."""
        ...


@runtime_checkable
class PrefixReader(Protocol):
    """A channel that reads back a prefix longer than :data:`NONCE_SIZE` bytes on its own:
    a trellis channel's lead holds 16 bytes, or 32 coded another way, so ``read(0, 32, None)``
    reads the 16-byte lead and the stream after it (docs/format.md#trellis-channels). Its
    ``capacity``, ``stored_limit``, ``read`` and ``write`` take such a prefix size too."""

    def read_prefix(self, size: int) -> bytes:
        """The prefix a write with a prefix of ``size`` bytes stored, or fewer bytes, none
        when the channel holds no prefix that long."""
        ...


def holds_prefix(channel: object, size: int) -> bool:
    """Whether ``channel`` reads back a prefix of ``size`` bytes: any channel one of up to
    :data:`NONCE_SIZE` bytes, a :class:`PrefixReader` a longer one as far as its ``capacity``
    goes. A frame with a longer prefix finds no room in any other channel."""
    return size <= NONCE_SIZE or isinstance(channel, PrefixReader)


def read_prefix(channel: Channel[object], size: int) -> bytes:
    """The prefix a write with a prefix of ``size`` bytes stored in ``channel``, or fewer
    bytes, none when it holds no prefix that long (:func:`holds_prefix`)."""
    if size <= NONCE_SIZE:
        return channel.read(0, size, None)

    if isinstance(channel, PrefixReader):
        return channel.read_prefix(size)

    return b""


class UnitOrder(StrEnum):
    """The order of an encrypted body's units (docs/format.md#keyed-order). A plain frame is
    always in the channel's own order, the public one."""

    KEYED = "keyed"  # from the password
    PUBLIC = "public"  # the channel's own, as without a password
    SEQUENTIAL = "sequential"  # Research's: in sequence, never permuted


@dataclass(frozen=True, slots=True)
class Candidate:
    """A method a carrier may hold, and the order of its body."""

    method: MethodKey
    order: UnitOrder


@dataclass(frozen=True, slots=True)
class Revealed:
    file: HiddenFile
    method: MethodKey
    cipher: CipherKey
    key_exchange: KeyExchange | None = None  # a recipient frame's, none for any other


class Step(Enum):
    """Stages reported while hiding or revealing, in the order they run."""

    LOCATE = auto()
    DERIVE_KEY = auto()
    ENCRYPT = auto()
    EMBED = auto()
    DECRYPT = auto()


StepCallback = Callable[[Step], None]

RECIPIENT_NEEDS_A_CIPHER = "Hiding for a public key needs encryption"
NOT_BOTH_KEYS = "Hide with a password or a public key, not both"
RECIPIENT_TAKES_NO_KEYFILE = "A keyfile goes with a password, not a public key"
NO_RECIPIENT_PREFIX = "This method can't hide for a public key: its channel holds no 32-byte prefix"


def _ignore_step(_step: Step) -> None:
    return None


def hide_steps(*, encrypted: bool, key_exchange: KeyExchange | None = None) -> tuple[Step, ...]:
    """A recipient frame (``key_exchange``) derives no key from a password: its exchange takes
    milliseconds, as part of encrypting."""
    if key_exchange is not None:
        return (Step.ENCRYPT, Step.EMBED)

    return (Step.DERIVE_KEY, Step.ENCRYPT, Step.EMBED) if encrypted else (Step.EMBED,)


def reveal_steps(*, encrypted: bool, has_private_key: bool = False) -> tuple[Step, ...]:
    """``encrypted``: a password is given, so its key is derived. A private key decrypts with
    no derivation (its file was unlocked before)."""
    if encrypted:
        return (Step.LOCATE, Step.DERIVE_KEY, Step.DECRYPT)

    return (Step.LOCATE, Step.DECRYPT) if has_private_key else (Step.LOCATE,)


def max_data_size(
    channel: Capacity, name: str, cipher_id: CipherKey, key_exchange: KeyExchange | None = None
) -> int:
    """Largest file (in bytes) named ``name`` that fits into ``channel``, in a recipient frame
    with ``key_exchange``."""
    return max(channel.capacity(0) - framing_size(channel, name, cipher_id, key_exchange), 0)


def framing_size(
    channel: Capacity, name: str, cipher_id: CipherKey, key_exchange: KeyExchange | None = None
) -> int:
    """The space of ``channel.capacity(0)`` that a file named ``name`` takes besides its
    bytes: the capacity less the largest file that fits, or, when not even an empty file
    fits, what an empty one needs, which is more than the capacity. With ``key_exchange``, a
    recipient frame's: at least :data:`RECIPIENT_EXTRA_SIZE` bytes more than a password
    frame's, and a post-quantum one's its ``kem_size`` more again."""
    overhead = payload.record_overhead(name)

    if cipher_id == CipherId.NONE:
        if key_exchange is not None:
            raise CipherStitchError(RECIPIENT_NEEDS_A_CIPHER)

        return channel.capacity(0) - channel.capacity(NONCE_SIZE) + _PLAIN.size + overhead

    cipher = ciphers.get(cipher_id)
    room = _encrypted_room(channel, key_exchange) - cipher.sealed_size(_HEADER.size)
    largest = _largest_record(cipher, room) - overhead

    if largest >= 0:
        return channel.capacity(0) - largest

    return channel.capacity(0) - room + cipher.sealed_size(overhead)


def _encrypted_room(channel: Capacity, key_exchange: KeyExchange | None) -> int:
    """The bytes an encrypted frame's sealed blocks may take: after the salt, or after a
    recipient frame's prefix but never more than :data:`RECIPIENT_EXTRA_SIZE` bytes less, and
    after a post-quantum frame's ML-KEM ciphertext."""
    after_salt = channel.capacity(kdf.SALT_SIZE)

    if key_exchange is None:
        return after_salt

    after_prefix = channel.capacity(recipient_frame.PREFIX_SIZE)

    return min(after_prefix, after_salt - RECIPIENT_EXTRA_SIZE) - key_exchange.kem_size


def hide[Output](
    channel: Channel[Output],
    file: HiddenFile,
    *,
    method: MethodKey,
    cipher_id: CipherKey,
    password: str | None = None,
    order: UnitOrder,
    on_step: StepCallback = _ignore_step,
    profile: kdf.Profile | None = None,
    is_masked: bool = True,
    keyfile_key: bytes | None = None,
    recipient: PublicKey | None = None,
    key_exchange: KeyExchange = KeyExchange.CLASSICAL,
) -> Output:
    """``on_step`` runs before each stage of :func:`hide_steps` and may raise to abort.
    ``profile`` is the KDF's, Standard's if ``None``. ``is_masked`` off (Research) stores a
    plain frame unmasked. ``keyfile_key`` joins the password (kdf.master_key). A
    ``recipient`` hides a recipient frame for that public key instead, with no password,
    keyfile or KDF, by ``key_exchange``: a post-quantum frame needs a post-quantum key."""
    record = payload.pack_record(file)

    if recipient is not None:
        if password:
            raise CipherStitchError(NOT_BOTH_KEYS)

        if keyfile_key is not None:
            raise CipherStitchError(RECIPIENT_TAKES_NO_KEYFILE)

        return _hide_for_recipient(
            channel, record, recipient, key_exchange, method, cipher_id, order, on_step
        )

    if cipher_id == CipherId.NONE:
        on_step(Step.EMBED)
        nonce = os.urandom(NONCE_SIZE)
        frame = _PLAIN.pack(MAGIC, VERSION, method_wire_id(method), len(record)) + record

        return channel.write(nonce, _mask(nonce, frame, is_masked), None)

    if not password:
        raise CipherStitchError("A password is required to encrypt")

    on_step(Step.DERIVE_KEY)
    salt = kdf.new_salt()
    master = kdf.master_key(password, salt, profile, keyfile_key)

    on_step(Step.ENCRYPT)
    body = _sealed(master, cipher_id, method, record)

    on_step(Step.EMBED)
    seed = _body_seed(order, kdf.subkey(master, kdf.ORDER_SEED))

    return channel.write(salt, body, seed)


def _hide_for_recipient[Output](
    channel: Channel[Output],
    record: bytes,
    recipient: PublicKey,
    key_exchange: KeyExchange,
    method: MethodKey,
    cipher_id: CipherKey,
    order: UnitOrder,
    on_step: StepCallback,
) -> Output:
    """A recipient frame: the exchange's 32-byte prefix, then a body sealed as a password
    frame's, after a post-quantum frame's encoded ML-KEM ciphertext, in the order the
    exchange keys (docs/format.md#recipient-frames)."""
    if cipher_id == CipherId.NONE:
        raise CipherStitchError(RECIPIENT_NEEDS_A_CIPHER)

    if not holds_prefix(channel, recipient_frame.PREFIX_SIZE):  # it couldn't read the frame back
        raise NotAvailableError(NO_RECIPIENT_PREFIX)

    if key_exchange is KeyExchange.POST_QUANTUM:
        recipient.xwing()  # a classical key, or a build without ML-KEM, fails before any work

    cipher = ciphers.get(cipher_id)
    kem_size = key_exchange.kem_size
    sealed_size = cipher.sealed_size(_HEADER.size) + cipher.sealed_size(len(record))
    room = _encrypted_room(channel, key_exchange)

    if sealed_size > room:  # the channel's own check leaves out RECIPIENT_EXTRA_SIZE
        size, available = kem_size + sealed_size, max(kem_size + room, 0)

        raise CapacityError(f"Payload is {size} bytes, this carrier holds at most {available}")

    on_step(Step.ENCRYPT)
    prefix, encoded, keys = recipient_frame.for_exchange(recipient, key_exchange)
    body = encoded + _sealed(keys.master, cipher_id, method, record)

    on_step(Step.EMBED)

    return channel.write(prefix, body, _body_seed(order, keys.order_seed))


def _sealed(master: bytes, cipher_id: CipherKey, method: MethodKey, record: bytes) -> bytes:
    """``seal(header) ‖ seal(record)`` with ``cipher_id``'s subkey of ``master``."""
    cipher = ciphers.get(cipher_id)
    key = kdf.subkey(master, cipher_key_info(cipher.id), cipher.key_size)
    header = _HEADER.pack(VERSION, cipher_wire_id(cipher_id), method_wire_id(method), len(record))

    return cipher.seal(key, _HEADER_COUNTER, header) + cipher.seal(key, _RECORD_COUNTER, record)


Group = tuple[Channel[object], Sequence[Candidate]]
"""A carrier opened by one channel type, and the method orders to try on it."""


def reveal(
    groups: Sequence[Group],
    password: str | None = None,
    on_step: StepCallback = _ignore_step,
    profile: kdf.Profile | None = None,
    cipher_id: CipherKey | None = None,
    is_masked: bool = True,
    keyfile_key: bytes | None = None,
    *,
    private_key: PrivateKey | None = None,
) -> Revealed:
    """See docs/format.md#revealing. ``on_step`` runs once before each stage of
    :func:`reveal_steps` and may raise to abort. ``profile`` is the KDF's, Standard's if
    ``None``. ``cipher_id`` limits it to that cipher (or to the plain frame), every installed
    one if ``None``. ``is_masked`` off (Research) reads plain frames unmasked. ``keyfile_key``
    joins the password (kdf.master_key). A ``private_key`` opens recipient frames, after the
    password's frames if both are given."""
    on_step(Step.LOCATE)

    if cipher_id in (None, CipherId.NONE):
        revealed = _reveal_plain(groups, is_masked)

        if revealed is not None:
            return revealed

    if not (password or private_key is not None) or cipher_id == CipherId.NONE:
        raise NoHiddenDataError(payload.NOT_FOUND_MESSAGE)

    tried = ciphers.encrypting() if cipher_id is None else (ciphers.get(cipher_id),)
    revealed = None

    if password:
        revealed = _reveal_encrypted(groups, password, on_step, profile, tried, keyfile_key)

    if revealed is None and private_key is not None:
        # After a password, the password's path has reported decrypting.
        on_decrypt = _ignore_step if password else on_step
        revealed = _reveal_for_key(groups, private_key, on_decrypt, tried)

    if revealed is None:
        hint = ciphers.missing_hint() if cipher_id is None else None
        raise NoHiddenDataError(payload.NOT_FOUND_MESSAGE, hint)

    return revealed


def _reveal_plain(groups: Sequence[Group], is_masked: bool) -> Revealed | None:
    for channel, candidates in groups:
        frame = _plain_frame(channel, candidates, is_masked)

        if frame is not None:
            method, length, nonce = frame
            masked = channel.read(NONCE_SIZE, _PLAIN.size + length, None)

            if len(masked) < _PLAIN.size + length:  # a stream channel lost its end
                raise NoHiddenDataError("Hidden data is truncated")

            record = _mask(nonce, masked, is_masked)[_PLAIN.size :]

            return Revealed(payload.unpack_record(record), method, CipherId.NONE)

    return None


def _reveal_encrypted(
    groups: Sequence[Group],
    password: str,
    on_step: StepCallback,
    profile: kdf.Profile | None,
    tried: Sequence[Cipher],
    keyfile_key: bytes | None,
) -> Revealed | None:
    """One key derivation per group that has room for a salt."""
    is_first = True

    for channel, candidates in groups:
        salt = channel.read(0, kdf.SALT_SIZE, None)

        if len(salt) < kdf.SALT_SIZE:
            continue

        if is_first:
            on_step(Step.DERIVE_KEY)

        master = kdf.master_key(password, salt, profile, keyfile_key)

        if is_first:
            on_step(Step.DECRYPT)
            is_first = False

        opening = _FrameOpening(kdf.SALT_SIZE, master, kdf.subkey(master, kdf.ORDER_SEED))
        revealed = _try_candidates(channel, candidates, opening, tried)

        if revealed is not None:
            return revealed

    return None


def _reveal_for_key(
    groups: Sequence[Group],
    private_key: PrivateKey,
    on_step: StepCallback,
    tried: Sequence[Cipher],
) -> Revealed | None:
    """No key derivation: one X25519 exchange per group that holds a recipient frame's
    prefix. A post-quantum key then tries the post-quantum frame in each, with another."""
    key = private_key.x25519()
    prefixed: list[tuple[Channel[object], Sequence[Candidate], bytes]] = []

    for channel, candidates in groups:
        prefix = read_prefix(channel, recipient_frame.PREFIX_SIZE)

        if len(prefix) < recipient_frame.PREFIX_SIZE:
            continue

        if not prefixed:
            on_step(Step.DECRYPT)

        prefixed.append((channel, candidates, prefix))
        keys = recipient_frame.from_prefix(prefix, key)

        if keys is None:
            continue

        opening = _FrameOpening(
            recipient_frame.PREFIX_SIZE, keys.master, keys.order_seed, KeyExchange.CLASSICAL
        )
        revealed = _try_candidates(channel, candidates, opening, tried)

        if revealed is not None:
            return revealed

    if private_key.kind is not Kind.POST_QUANTUM or not prefixed:
        return None

    # After every classical try, so that a build without ML-KEM still finds a classical frame.
    xwing = private_key.xwing()

    for channel, candidates, prefix in prefixed:
        opened = recipient_frame.post_quantum_from_prefix(prefix, xwing)

        if opened is not None:
            revealed = _try_post_quantum(channel, candidates, opened, tried)

            if revealed is not None:
                return revealed

    return None


def _try_post_quantum(
    channel: Channel[object],
    candidates: Sequence[Candidate],
    opened: recipient_frame.PostQuantumOpening,
    tried: Sequence[Cipher],
) -> Revealed | None:
    """The master key lies in the body, so each order derives its own."""
    kem_size = KeyExchange.POST_QUANTUM.kem_size

    for candidate in candidates:
        encoded = channel.read(
            recipient_frame.PREFIX_SIZE, kem_size, _body_seed(candidate.order, opened.order_seed)
        )

        if len(encoded) < kem_size:
            continue

        keys = opened.keys(encoded)
        opening = _FrameOpening(
            recipient_frame.PREFIX_SIZE, keys.master, keys.order_seed, KeyExchange.POST_QUANTUM
        )
        revealed = _try_candidates(channel, (candidate,), opening, tried)

        if revealed is not None:
            return revealed

    return None


@dataclass(frozen=True, slots=True)
class _FrameOpening:
    """What opens an encrypted frame's body: the size of the prefix before it, the master key
    of the ciphers' subkeys, the seed of the keyed order and a recipient frame's exchange."""

    prefix_size: int
    master: bytes = field(repr=False)
    order_seed: bytes = field(repr=False)
    key_exchange: KeyExchange | None = None

    @property
    def kem_size(self) -> int:
        """The body's bytes before its sealed header."""
        return 0 if self.key_exchange is None else self.key_exchange.kem_size


def _try_candidates(
    channel: Channel[object],
    candidates: Sequence[Candidate],
    opening: _FrameOpening,
    tried: Sequence[Cipher],
) -> Revealed | None:
    for candidate in candidates:
        seed = _body_seed(candidate.order, opening.order_seed)

        for cipher in tried:
            revealed = _try_cipher(channel, candidate, seed, cipher, opening)

            if revealed is not None:
                return revealed

    return None


def _plain_frame(
    channel: Channel[object], candidates: Sequence[Candidate], is_masked: bool
) -> tuple[MethodKey, int, bytes] | None:
    """Method, record length and nonce of a plain frame at the start of ``channel``, if
    valid."""
    nonce = channel.read(0, NONCE_SIZE, None)
    masked = channel.read(NONCE_SIZE, _PLAIN.size, None)

    if len(nonce) < NONCE_SIZE or len(masked) < _PLAIN.size:
        return None

    magic, version, method_id, length = _PLAIN.unpack(_mask(nonce, masked, is_masked))
    methods = {
        method_wire_id(c.method): c.method for c in candidates if c.order is UnitOrder.PUBLIC
    }

    if magic != MAGIC or version != VERSION or method_id not in methods:
        return None

    if _PLAIN.size + length > channel.stored_limit(NONCE_SIZE):
        return None

    return methods[method_id], length, nonce


def _body_seed(order: UnitOrder, order_seed: bytes) -> bytes | None:
    """What a channel orders an encrypted body by: ``order_seed`` (the ``order`` subkey) for
    the keyed order."""
    match order:
        case UnitOrder.KEYED:
            return order_seed
        case UnitOrder.PUBLIC:
            return None
        case UnitOrder.SEQUENTIAL:
            return SEQUENTIAL_SEED
        case _:
            assert_never(order)


def _mask(nonce: bytes, data: bytes, is_masked: bool = True) -> bytes:
    """``data`` XOR a keystream from a public label and ``nonce``: tools that do not know the
    format see random bytes instead of a plain frame. Masking twice gives ``data`` back.
    ``data`` itself when ``is_masked`` is off."""
    if not is_masked:
        return data

    stream = hashlib.shake_256(_MASK_LABEL + nonce).digest(len(data))

    return (int.from_bytes(data) ^ int.from_bytes(stream)).to_bytes(len(data))


def _try_cipher(
    channel: Channel[object],
    candidate: Candidate,
    seed: bytes | None,
    cipher: Cipher,
    opening: _FrameOpening,
) -> Revealed | None:
    """The payload if ``cipher`` opens the header in this order, ``None`` if it does not."""
    key = kdf.subkey(opening.master, cipher_key_info(cipher.id), cipher.key_size)
    length = _open_header(channel, candidate, seed, cipher, key, opening)

    if length is None:
        return None

    start = opening.kem_size + cipher.sealed_size(_HEADER.size)
    record_size = cipher.sealed_size(length)
    sealed = channel.read(opening.prefix_size, start + record_size, seed)[start:]

    if len(sealed) < record_size:  # a stream channel lost its end
        raise NoHiddenDataError("Hidden data is truncated")

    try:
        record = cipher.unseal(key, _RECORD_COUNTER, sealed)
    except DecryptionError as exc:  # header authentic, record not: modified after hiding
        raise NoHiddenDataError(payload.NOT_FOUND_MESSAGE) from exc

    file = payload.unpack_record(record)

    return Revealed(file, candidate.method, cipher.id, opening.key_exchange)


def _open_header(
    channel: Channel[object],
    candidate: Candidate,
    seed: bytes | None,
    cipher: Cipher,
    key: bytes,
    opening: _FrameOpening,
) -> int | None:
    """The record length, if ``key`` opens the sealed header after the opening's prefix (and
    a post-quantum frame's ML-KEM ciphertext) in this order and the header names this cipher
    and method with a record that fits."""
    header_size = cipher.sealed_size(_HEADER.size)
    start, prefix_size = opening.kem_size, opening.prefix_size
    sealed_header = channel.read(prefix_size, start + header_size, seed)[start:]

    if len(sealed_header) < header_size:
        return None

    try:
        header = cipher.unseal(key, _HEADER_COUNTER, sealed_header)
    except DecryptionError:
        return None

    # An authentic block from the wrong slot (Fernet ignores the counter): a record of another
    # size fails here, one of the header's size fails on its first byte, the u16 name length's
    # high byte, which is 0 for every valid name (at most 255 bytes), never VERSION.
    if len(header) != _HEADER.size:
        return None

    version, cipher_id, method_id, length = _HEADER.unpack(header)
    expected = (VERSION, cipher_wire_id(cipher.id), method_wire_id(candidate.method))

    if (version, cipher_id, method_id) != expected:
        return None

    if start + header_size + cipher.sealed_size(length) > channel.stored_limit(prefix_size):
        return None

    return int(length)


def _largest_record(cipher: Cipher, room: int) -> int:
    """Largest record length whose sealed size fits into ``room`` bytes, or -1."""
    low, high = -1, room

    while low < high:
        middle = (low + high + 1) // 2

        if cipher.sealed_size(middle) <= room:
            low = middle
        else:
            high = middle - 1

    return low
