"""Key encapsulation for recipient frames (docs/format.md#recipient-frames): an X25519 exchange
whose ephemeral key is stored as an Elligator 2 representative, DHKEM(X25519, HKDF-SHA256) of
RFC 9180 §4.1 on it, and the seed of the body's order."""

import hashlib
import hmac
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

from cipherstitch.recipients import curve25519

STORED_SIZE = curve25519.KEY_SIZE
SECRET_SIZE = 32
DHKEM_X25519 = 0x0020  # RFC 9180's kem_id
_SUITE_ID = b"KEM" + DHKEM_X25519.to_bytes(2, "big")
_HPKE_LABEL = b"HPKE-v1"
_ORDER_LABEL = b"cipherstitch recipient order"


@dataclass(frozen=True, slots=True)
class Exchange:
    """One X25519 exchange between an ephemeral key and a recipient's key."""

    stored: bytes  # the ephemeral key's representative, the frame's first bytes
    ephemeral: bytes  # the dirty ephemeral public key that ``stored`` decodes to
    recipient: bytes  # the recipient's public key
    secret: bytes = field(repr=False)  # X25519 of the two


def exchange_with(recipient: X25519PublicKey) -> Exchange:
    """A fresh ephemeral key's exchange with ``recipient``, for hiding."""
    while True:  # about two tries: half the keys have no representative
        ephemeral = X25519PrivateKey.generate()
        encoded = curve25519.encode(ephemeral.public_key().public_bytes_raw())

        if encoded is not None:
            break

    return Exchange(
        stored=encoded.representative,
        ephemeral=encoded.public_key,
        recipient=recipient.public_bytes_raw(),
        secret=ephemeral.exchange(recipient),
    )


def exchange_from(stored: bytes, key: X25519PrivateKey) -> Exchange | None:
    """The exchange that ``stored`` (any 32 bytes) starts with ``key``, for revealing, or
    ``None`` when it decodes to a point of small order, which gives no secret."""
    ephemeral = curve25519.decode(stored)

    try:
        secret = key.exchange(X25519PublicKey.from_public_bytes(ephemeral))
    except ValueError:  # an all-zero secret: no key could have made this
        return None

    return Exchange(stored, ephemeral, key.public_key().public_bytes_raw(), secret)


def dhkem_secret(exchange: Exchange) -> bytes:
    """DHKEM(X25519, HKDF-SHA256)'s shared secret, ExtractAndExpand(dh, enc ‖ pkRm), with the
    dirty ephemeral key as enc."""
    prk = _labeled_extract(b"eae_prk", exchange.secret)
    context = exchange.ephemeral + exchange.recipient

    return _labeled_expand(prk, b"shared_secret", context, SECRET_SIZE)


def order_seed(exchange: Exchange) -> bytes:
    """What the body's keyed order is derived from. Only the sender and the recipient can
    compute it, whoever else knows the recipient's public key."""
    material = exchange.secret + exchange.ephemeral + exchange.recipient
    hkdf = HKDF(algorithm=SHA256(), length=SECRET_SIZE, salt=None, info=_ORDER_LABEL)

    return hkdf.derive(material)


def _labeled_extract(label: bytes, ikm: bytes) -> bytes:
    """RFC 9180's LabeledExtract with an empty salt."""
    return hmac.new(b"", _HPKE_LABEL + _SUITE_ID + label + ikm, hashlib.sha256).digest()


def _labeled_expand(prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    labeled_info = length.to_bytes(2, "big") + _HPKE_LABEL + _SUITE_ID + label + info

    return HKDFExpand(algorithm=SHA256(), length=length, info=labeled_info).derive(prk)
