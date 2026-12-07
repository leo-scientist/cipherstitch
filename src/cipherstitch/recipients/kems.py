"""Key encapsulation for recipient frames (docs/format.md#recipient-frames): an X25519 exchange
whose ephemeral key is stored as an Elligator 2 representative, DHKEM(X25519, HKDF-SHA256) of
RFC 9180 §4.1 on it, and the seed of the body's order. Post-quantum frames use X-Wing
(draft-connolly-cfrg-xwing-kem-11) instead of DHKEM, with the same kind of exchange as its
X25519 part (docs/format.md#post-quantum-frames)."""

import hashlib
import hmac
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Self

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

from cipherstitch.errors import NotAvailableError
from cipherstitch.recipients import curve25519, kemeleon

STORED_SIZE = curve25519.KEY_SIZE
SECRET_SIZE = 32
DHKEM_X25519 = 0x0020  # RFC 9180's kem_id
_SUITE_ID = b"KEM" + DHKEM_X25519.to_bytes(2, "big")
_HPKE_LABEL = b"HPKE-v1"
_ORDER_LABEL = b"cipherstitch recipient order"
XWING_SEED_SIZE = 32
MLKEM_PUBLIC_KEY_SIZE = 1184
_MLKEM_VECTOR_SIZE = 1152  # t, 768 coefficients of 12 bits, before the 32-byte seed rho
XWING_PUBLIC_KEY_SIZE = MLKEM_PUBLIC_KEY_SIZE + curve25519.KEY_SIZE  # pk_M ‖ pk_X, 1216
_XWING_EXPANDED_SIZE = 96  # SHAKE256's output: ML-KEM's d ‖ z, then the X25519 private key
_MLKEM_SEED_SIZE = 64
# X-Wing's combiner label, "\.//^\" in ASCII.
_XWING_LABEL = bytes([0x5C, 0x2E, 0x2F, 0x2F, 0x5E, 0x5C])
MLKEM_UNAVAILABLE = (
    "Post-quantum keys need ML-KEM, which this cryptography package's OpenSSL lacks. OpenSSL "
    "3.5 and later have it"
)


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


@dataclass(frozen=True, slots=True)
class XWingPublicKey:
    """An X-Wing encapsulation key: ML-KEM-768's ``pk_M`` and the X25519 key ``pk_X``."""

    mlkem: MLKEM768PublicKey
    x25519: X25519PublicKey

    @classmethod
    def from_bytes(cls, data: bytes) -> Self:
        """The key in ``data``, ``pk_M ‖ pk_X``. Raises ``ValueError`` unless
        :func:`is_xwing_public_key`, and ``NotAvailableError`` without ML-KEM."""
        if not is_xwing_public_key(data):
            raise ValueError("Not an X-Wing public key")

        mlkem_key, x25519_key = data[:MLKEM_PUBLIC_KEY_SIZE], data[MLKEM_PUBLIC_KEY_SIZE:]
        mlkem = _with_mlkem(lambda: MLKEM768PublicKey.from_public_bytes(mlkem_key))

        return cls(mlkem, X25519PublicKey.from_public_bytes(x25519_key))

    def public_bytes(self) -> bytes:
        return self.mlkem.public_bytes_raw() + self.x25519.public_bytes_raw()


@dataclass(frozen=True, slots=True)
class XWingPrivateKey:
    """An X-Wing decapsulation key, expanded from its 32-byte seed."""

    mlkem: MLKEM768PrivateKey = field(repr=False)
    x25519: X25519PrivateKey = field(repr=False)

    def public_key(self) -> XWingPublicKey:
        return XWingPublicKey(self.mlkem.public_key(), self.x25519.public_key())


def is_xwing_public_key(data: bytes) -> bool:
    """Whether ``data`` (``pk_M ‖ pk_X``) can be a recipient's X-Wing public key: ``pk_M``
    passes ML-KEM's encapsulation key check and ``pk_X`` is a key a recipient can have
    (curve25519.is_public_key). Pure Python, so a post-quantum key's text reads, and its
    classical part works, without ML-KEM."""
    if len(data) != XWING_PUBLIC_KEY_SIZE:
        return False

    x25519_key = data[MLKEM_PUBLIC_KEY_SIZE:]

    return is_mlkem_public_key(data[:MLKEM_PUBLIC_KEY_SIZE]) and curve25519.is_public_key(
        x25519_key
    )


def is_mlkem_public_key(data: bytes) -> bool:
    """FIPS 203 §7.2's encapsulation key check: ``ByteEncode₁₂(ByteDecode₁₂(t))`` gives ``t``
    back, so every 12-bit coefficient of ``t`` is below q. ``rho``, the last 32 bytes, can be
    anything."""
    if len(data) != MLKEM_PUBLIC_KEY_SIZE:
        return False

    vector = data[:_MLKEM_VECTOR_SIZE]

    for start in range(0, _MLKEM_VECTOR_SIZE, 3):  # two coefficients in each 3 bytes
        low, middle, high = vector[start : start + 3]
        first, second = low | (middle & 0x0F) << 8, middle >> 4 | high << 4

        if first >= kemeleon.Q or second >= kemeleon.Q:
            return False

    return True


def xwing_private_key(seed: bytes) -> XWingPrivateKey:
    """X-Wing's ``expandDecapsulationKey``: SHAKE256 of ``seed`` gives ML-KEM-768's ``d ‖ z``
    (its 64-byte seed, as FIPS 203's ``KeyGen_internal`` takes them) and the X25519 private
    key. Raises ``NotAvailableError`` without ML-KEM."""
    if len(seed) != XWING_SEED_SIZE:
        raise ValueError(f"An X-Wing seed is {XWING_SEED_SIZE} bytes")

    expanded = hashlib.shake_256(seed).digest(_XWING_EXPANDED_SIZE)
    mlkem_seed, x25519_key = expanded[:_MLKEM_SEED_SIZE], expanded[_MLKEM_SEED_SIZE:]
    mlkem = _with_mlkem(lambda: MLKEM768PrivateKey.from_seed_bytes(mlkem_seed))

    return XWingPrivateKey(mlkem, X25519PrivateKey.from_private_bytes(x25519_key))


def xwing_encapsulate(key: XWingPublicKey, exchange: Exchange) -> tuple[bytes, bytes]:
    """X-Wing's ``Encapsulate`` whose X25519 part is ``exchange``, made by
    :func:`exchange_with` with ``key.x25519``: ``ct_X`` is its dirty ephemeral key, which is
    what gets stored. Returns ML-KEM's ciphertext ``ct_M`` and the shared secret."""
    mlkem_secret, ciphertext = key.mlkem.encapsulate()

    return ciphertext, xwing_secret(mlkem_secret, exchange)


def xwing_decapsulate(key: XWingPrivateKey, ciphertext: bytes, exchange: Exchange) -> bytes:
    """X-Wing's ``Decapsulate`` of ML-KEM's ``ciphertext`` (any 1088 bytes: ML-KEM's implicit
    rejection gives a secret nobody shares for one nobody made) with the X25519 part
    ``exchange``, made by :func:`exchange_from` with ``key.x25519``."""
    return xwing_secret(key.mlkem.decapsulate(ciphertext), exchange)


def xwing_secret(mlkem_secret: bytes, exchange: Exchange) -> bytes:
    """X-Wing's combiner: SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label), with the dirty
    ephemeral key as ``ct_X``."""
    material = mlkem_secret + exchange.secret + exchange.ephemeral + exchange.recipient

    return hashlib.sha3_256(material + _XWING_LABEL).digest()


def is_mlkem_available() -> bool:
    """Whether OpenSSL has ML-KEM, so that post-quantum keys and frames can be made: a fresh
    key pair, about 0.1 ms, tells, where a version number might not."""
    try:
        MLKEM768PrivateKey.generate()
    except UnsupportedAlgorithm:
        return False

    return True


def _with_mlkem[Key](make: Callable[[], Key]) -> Key:
    """``make()``, or ``NotAvailableError`` when OpenSSL has no ML-KEM (a build against
    OpenSSL older than 3.5)."""
    try:
        return make()
    except UnsupportedAlgorithm as exc:
        raise NotAvailableError(MLKEM_UNAVAILABLE) from exc
