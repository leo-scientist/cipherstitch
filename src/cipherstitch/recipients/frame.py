"""The keys of a recipient frame (docs/format.md#recipient-frames): its 32-byte prefix stores an
X25519 exchange's ephemeral key, which gives the master key of its ciphers' subkeys and the seed
of its body's keyed order. The container lays the frame out as a password frame's."""

from dataclasses import dataclass, field
from enum import StrEnum

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from cipherstitch import kdf
from cipherstitch.recipients import kems
from cipherstitch.recipients.keys import PublicKey

PREFIX_SIZE = kems.STORED_SIZE
MASTER_LABEL = "cipherstitch recipient x25519"  # HKDF info of the master key


class KeyExchange(StrEnum):
    """How a recipient frame's key was agreed. A password frame has none."""

    CLASSICAL = "classical"  # X25519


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


def _keys(exchange: kems.Exchange) -> FrameKeys:
    master = kdf.subkey(kems.dhkem_secret(exchange), MASTER_LABEL)

    return FrameKeys(master, kems.order_seed(exchange))
