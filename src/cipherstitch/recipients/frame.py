"""The keys of a recipient frame (docs/format.md#recipient-frames): its 32-byte prefix stores an
X25519 exchange's ephemeral key, which gives the master key of its ciphers' subkeys and the seed
of its body's keyed order. A post-quantum frame's body starts with an encoded ML-KEM
ciphertext, which joins the exchange in X-Wing (docs/format.md#post-quantum-frames). The
container lays the frame out as a password frame's."""

from dataclasses import dataclass, field
from enum import StrEnum

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from cipherstitch import kdf
from cipherstitch.recipients import kemeleon, kems
from cipherstitch.recipients.keys import PublicKey

PREFIX_SIZE = kems.STORED_SIZE
MASTER_LABEL = "cipherstitch recipient x25519"  # HKDF info of the master key
XWING_MASTER_LABEL = "cipherstitch recipient xwing"  # a post-quantum frame's


class KeyExchange(StrEnum):
    """How a recipient frame's key was agreed. A password frame has none."""

    CLASSICAL = "classical"  # X25519
    POST_QUANTUM = "post-quantum"  # X-Wing: X25519 and ML-KEM-768

    @property
    def kem_size(self) -> int:
        """The bytes the body starts with before its sealed header."""
        return kemeleon.ENCODED_SIZE if self is KeyExchange.POST_QUANTUM else 0


@dataclass(frozen=True, slots=True)
class FrameKeys:
    master: bytes = field(repr=False)  # as a password frame's master key
    order_seed: bytes = field(repr=False)  # as a password frame's ``order`` subkey


def for_recipient(recipient: PublicKey) -> tuple[bytes, FrameKeys]:
    """A fresh exchange with ``recipient``: the frame's prefix and its keys."""
    exchange = kems.exchange_with(recipient.x25519())

    return exchange.stored, _keys(exchange)


def from_prefix(prefix: bytes, key: X25519PrivateKey) -> FrameKeys | None:
    """The keys of the frame that ``prefix`` (any 32 bytes) would start for ``key``, or
    ``None`` when it holds a point of small order, which no sender could have stored."""
    exchange = kems.exchange_from(prefix, key)

    if exchange is None:
        return None

    return _keys(exchange)


def for_exchange(recipient: PublicKey, key_exchange: KeyExchange) -> tuple[bytes, bytes, FrameKeys]:
    """A fresh frame for ``recipient`` by ``key_exchange``: its prefix, what its body starts
    with before the sealed header, and its keys."""
    if key_exchange is KeyExchange.POST_QUANTUM:
        return for_post_quantum(recipient)

    prefix, keys = for_recipient(recipient)

    return prefix, b"", keys


def for_post_quantum(recipient: PublicKey) -> tuple[bytes, bytes, FrameKeys]:
    """A fresh X-Wing encapsulation for ``recipient``'s post-quantum part: the frame's prefix,
    the encoded ML-KEM ciphertext its body starts with, and its keys."""
    key = recipient.xwing()
    exchange = kems.exchange_with(key.x25519)

    # About 1.3 tries. A failed encoding takes a new ciphertext: trying the same one again
    # would make the stored bytes depend on it.
    while True:
        ciphertext, secret = kems.xwing_encapsulate(key, exchange)
        encoded = kemeleon.encode_ciphertext(ciphertext)

        if encoded is not None:
            break

    return exchange.stored, encoded, _post_quantum_keys(secret, exchange)


@dataclass(frozen=True, slots=True)
class PostQuantumOpening:
    """What a post-quantum frame's prefix gives a post-quantum key: the order of the body,
    which holds the rest of the key."""

    key: kems.XWingPrivateKey = field(repr=False)
    exchange: kems.Exchange = field(repr=False)

    @property
    def order_seed(self) -> bytes:
        return kems.order_seed(self.exchange)

    def keys(self, encoded: bytes) -> FrameKeys:
        """The frame's keys if its body starts with ``encoded`` (any 1252 bytes)."""
        ciphertext = kemeleon.decode_ciphertext(encoded)
        secret = kems.xwing_decapsulate(self.key, ciphertext, self.exchange)

        return _post_quantum_keys(secret, self.exchange)


def post_quantum_from_prefix(prefix: bytes, key: kems.XWingPrivateKey) -> PostQuantumOpening | None:
    """As :func:`from_prefix`, with the X25519 part of an X-Wing ``key``."""
    exchange = kems.exchange_from(prefix, key.x25519)

    if exchange is None:
        return None

    return PostQuantumOpening(key, exchange)


def _keys(exchange: kems.Exchange) -> FrameKeys:
    master = kdf.subkey(kems.dhkem_secret(exchange), MASTER_LABEL)

    return FrameKeys(master, kems.order_seed(exchange))


def _post_quantum_keys(secret: bytes, exchange: kems.Exchange) -> FrameKeys:
    """Only the order seed comes from the X25519 part alone: a reader needs the order to find
    the ML-KEM ciphertext."""
    return FrameKeys(kdf.subkey(secret, XWING_MASTER_LABEL), kems.order_seed(exchange))
