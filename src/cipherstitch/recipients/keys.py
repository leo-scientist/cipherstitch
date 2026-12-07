"""Recipient keys (docs/format.md#recipient-keys). A private key is a 32-byte random seed
that the key pairs are derived from, kept in a file locked with a passphrase that looks like
random bytes. A public key is one line of Bech32m text. A classical key is one X25519 pair. A
post-quantum key adds an X-Wing pair, so it also works as the classical key of its seed."""

import hashlib
import os
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cipherstitch import kdf
from cipherstitch.ciphers.base import AEAD_TAG_SIZE
from cipherstitch.errors import (
    CipherStitchError,
    DamagedPublicKeyError,
    InvalidPublicKeyError,
    NotAvailableError,
    UnlockError,
)
from cipherstitch.files import regular_file_problem, write_new
from cipherstitch.recipients import bech32, curve25519, kems

VERSION = 1
SEED_SIZE = 32
HASH_SIZE = 4
FINGERPRINT_SIZE = 10
# The public key's text, or a .cspub file, read at most: a post-quantum key is about 2000
# characters, and a longer paste can't be one.
MAX_TEXT_LENGTH = 8 * 1024
HASH_LABEL = b"cipherstitch public key"
FINGERPRINT_LABEL = b"cipherstitch fingerprint"
X25519_LABEL = "cipherstitch private key x25519"
# The X-Wing seed of a post-quantum key. X25519_LABEL gives its classical part, so a
# post-quantum key and the classical key of the same seed share one X25519 pair.
XWING_LABEL = "cipherstitch private key xwing"
FILE_LABEL = "cipherstitch private key file"  # the file key's HKDF info and the AEAD's AAD
_HEADER_SIZE = 2  # version, kind
FILE_SIZE = kdf.SALT_SIZE + _HEADER_SIZE + SEED_SIZE + AEAD_TAG_SIZE
# Each file key seals one block, since every file draws a fresh salt.
_NONCE = bytes(12)
_AAD = FILE_LABEL.encode()
_FINGERPRINT_GROUP = 4

NOT_A_KEY = "This isn't a CipherStitch public key. A public key starts with ciphst1 or ciphstpq1"
DAMAGED = (
    "This public key is damaged and its checksum doesn't match. Ask the recipient to send it "
    "again, or open their .cspub file"
)
NO_POST_QUANTUM_PART = "This key is classical: it has no post-quantum part"
NEWER_PUBLIC_KEY = "This public key needs a newer version of CipherStitch"


class Kind(IntEnum):
    """A key's kind, its byte in the key text and the private key file."""

    CLASSICAL = 1
    POST_QUANTUM = 2

    @property
    def prefix(self) -> str:
        """The Bech32m prefix of its public keys."""
        return _PREFIXES[self]


_PREFIXES = {Kind.CLASSICAL: "ciphst", Kind.POST_QUANTUM: "ciphstpq"}
_CLASSICAL_SIZE = curve25519.KEY_SIZE
# The X25519 public key, then a post-quantum key's X-Wing public key.
_KEY_SIZES = {
    Kind.CLASSICAL: _CLASSICAL_SIZE,
    Kind.POST_QUANTUM: _CLASSICAL_SIZE + kems.XWING_PUBLIC_KEY_SIZE,
}
_PREFIX_KINDS = {prefix: kind for kind, prefix in _PREFIXES.items()}
_KEY_STARTS = tuple(prefix + bech32.SEPARATOR for prefix in _PREFIXES.values())


@dataclass(frozen=True, slots=True)
class PublicKey:
    """A recipient's public key. Its ``key`` is its X25519 public key, and a post-quantum
    key's X-Wing public key after it (``pk_M ‖ pk_X``)."""

    kind: Kind
    key: bytes

    def __post_init__(self) -> None:
        """Checks every part without ML-KEM, so that a post-quantum key's classical part
        works on a build that lacks it."""
        if len(self.key) != _KEY_SIZES[self.kind]:
            raise InvalidPublicKeyError(NOT_A_KEY)

        classical, xwing = self.key[:_CLASSICAL_SIZE], self.key[_CLASSICAL_SIZE:]

        if not curve25519.is_public_key(classical):
            raise InvalidPublicKeyError(NOT_A_KEY)

        if self.kind is Kind.POST_QUANTUM and not kems.is_xwing_public_key(xwing):
            raise InvalidPublicKeyError(NOT_A_KEY)

    @property
    def text(self) -> str:
        """The key as one line of lowercase letters and digits: ``ciphst1…``."""
        body = bytes([VERSION, self.kind]) + self.key

        return bech32.encode(self.kind.prefix, body + _payload_hash(body))

    @property
    def fingerprint(self) -> str:
        """What people compare out of band: 5 groups of 4 hex digits, ``4F2A 9C1B …``."""
        digest = hashlib.sha256(FINGERPRINT_LABEL + bytes([self.kind]) + self.key).digest()
        digits = digest[:FINGERPRINT_SIZE].hex().upper()
        groups = range(0, len(digits), _FINGERPRINT_GROUP)

        return " ".join(digits[start : start + _FINGERPRINT_GROUP] for start in groups)

    def x25519(self) -> X25519PublicKey:
        """The classical key exchange's key, a post-quantum key's classical part too."""
        return X25519PublicKey.from_public_bytes(self.key[:_CLASSICAL_SIZE])

    def xwing(self) -> kems.XWingPublicKey:
        """A post-quantum key's X-Wing public key. Raises ``NotAvailableError`` without
        ML-KEM."""
        if self.kind is not Kind.POST_QUANTUM:
            raise NotAvailableError(NO_POST_QUANTUM_PART)

        try:
            return kems.XWingPublicKey.from_bytes(self.key[_CLASSICAL_SIZE:])
        except ValueError as exc:
            raise InvalidPublicKeyError(NOT_A_KEY) from exc


@dataclass(frozen=True, slots=True)
class PrivateKey:
    """A private key: the ``seed`` every key pair of its kind is derived from."""

    kind: Kind
    seed: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if len(self.seed) != SEED_SIZE:
            raise ValueError(f"A private key's seed is {SEED_SIZE} bytes")

    def x25519(self) -> X25519PrivateKey:
        """The classical key exchange's key, a post-quantum key's classical part too."""
        return X25519PrivateKey.from_private_bytes(kdf.subkey(self.seed, X25519_LABEL))

    def xwing(self) -> kems.XWingPrivateKey:
        """A post-quantum key's X-Wing key. Raises ``NotAvailableError`` without ML-KEM."""
        if self.kind is not Kind.POST_QUANTUM:
            raise NotAvailableError(NO_POST_QUANTUM_PART)

        return kems.xwing_private_key(kdf.subkey(self.seed, XWING_LABEL, kems.XWING_SEED_SIZE))

    def public_key(self) -> PublicKey:
        """Raises ``NotAvailableError`` for a post-quantum key without ML-KEM."""
        key = self.x25519().public_key().public_bytes_raw()

        if self.kind is Kind.POST_QUANTUM:
            key += self.xwing().public_key().public_bytes()

        return PublicKey(self.kind, key)


def new_private_key(kind: Kind = Kind.CLASSICAL) -> PrivateKey:
    """A fresh private key of ``kind``. Which kinds a mode may create is the caller's rule:
    Standard creates classical keys only."""
    return PrivateKey(kind, os.urandom(SEED_SIZE))


def create_private_key(path: Path, passphrase: str, kind: Kind = Kind.CLASSICAL) -> PrivateKey:
    """A new private key, saved to ``path`` locked with ``passphrase`` in a file only its owner
    can read. Never replaces a file, or follows a link, already at ``path``. The passphrase's
    strength is the caller's to check. A post-quantum key needs ML-KEM (``NotAvailableError``
    before any file is written)."""
    key = new_private_key(kind)
    key.public_key()
    write_new(path, _locked(key, passphrase, kdf.new_salt()), 0o600)

    return key


def unlock(path: Path, passphrase: str) -> PrivateKey:
    """The private key in the file at ``path``. A wrong passphrase and a file that isn't a
    private key give the same :class:`UnlockError`. A missing file keeps its
    ``FileNotFoundError``."""
    problem = regular_file_problem(path)  # before opening: a named pipe would block

    if problem is not None:
        raise CipherStitchError(f"Private key {problem}")

    with path.open("rb") as file:
        data = file.read(FILE_SIZE + 1)

    if len(data) != FILE_SIZE:
        raise _unlock_error(path)

    salt, sealed = data[: kdf.SALT_SIZE], data[kdf.SALT_SIZE :]

    try:
        plain = AESGCM(_file_key(passphrase, salt)).decrypt(_NONCE, sealed, _AAD)
    except InvalidTag as exc:
        raise _unlock_error(path) from exc

    version, kind, seed = plain[0], plain[1], plain[_HEADER_SIZE:]

    if version != VERSION or kind not in Kind:
        raise NotAvailableError(f"{path.name} needs a newer version of CipherStitch")

    return PrivateKey(Kind(kind), seed)


def parse_public_key(text: str) -> PublicKey:
    """The public key that ``text`` holds. Text pasted from a chat works: whitespace anywhere,
    line breaks included, is dropped, and case is ignored."""
    if len(text) > MAX_TEXT_LENGTH:  # before decoding, which takes a while on a huge paste
        raise InvalidPublicKeyError(NOT_A_KEY)

    compact = "".join(text.split())

    if not compact.isascii():
        raise _refusal(compact)

    try:
        prefix, data = bech32.decode(compact.lower())  # a chat may capitalize the first letter
    except bech32.Bech32Error as exc:
        raise _refusal(compact) from exc

    return _public_key(prefix, data)


def read_public_key(path: Path) -> PublicKey:
    """The public key in the .cspub file at ``path``. A missing file keeps its
    ``FileNotFoundError``."""
    problem = regular_file_problem(path)

    if problem is not None:
        raise CipherStitchError(f"Public key {problem}")

    with path.open("rb") as file:
        data = file.read(MAX_TEXT_LENGTH + 1)

    not_a_key = f"{path.name} isn't a CipherStitch public key"

    if len(data) > MAX_TEXT_LENGTH:
        raise InvalidPublicKeyError(not_a_key)

    try:
        return parse_public_key(data.decode("utf-8-sig"))
    except DamagedPublicKeyError as exc:
        message = f"{path.name} is damaged and its checksum doesn't match"

        raise DamagedPublicKeyError(message) from exc
    except (InvalidPublicKeyError, UnicodeDecodeError) as exc:
        raise InvalidPublicKeyError(not_a_key) from exc


def save_public_key(path: Path, key: PublicKey) -> None:
    """``key``'s text and a line break in a new .cspub file. Never replaces a file, or follows
    a link, already at ``path``."""
    write_new(path, f"{key.text}\n".encode("ascii"), 0o666)


def is_key_text(text: str) -> bool:
    """Whether ``text`` starts as a public key's text does, ``ciphst1`` or ``ciphstpq1``,
    whitespace and case aside: a key, perhaps a damaged one, rather than a file's path."""
    return "".join(text.split()).lower().startswith(_KEY_STARTS)


def _public_key(prefix: str, data: bytes) -> PublicKey:
    """The key in a decoded text's ``data``: version, kind, key and hash."""
    kind = _PREFIX_KINDS.get(prefix)

    if kind is None or len(data) < _HEADER_SIZE + HASH_SIZE:
        raise InvalidPublicKeyError(NOT_A_KEY)

    body, digest = data[:-HASH_SIZE], data[-HASH_SIZE:]

    # Bech32m misses two equal changes 1023 characters apart, which a post-quantum key spans.
    # The hash comes first, so that damage to the version byte reads as damage.
    if _payload_hash(body) != digest:
        raise DamagedPublicKeyError(DAMAGED)

    if body[0] != VERSION:
        raise NotAvailableError(NEWER_PUBLIC_KEY)

    if body[1] != kind:
        raise InvalidPublicKeyError(NOT_A_KEY)

    return PublicKey(kind, body[_HEADER_SIZE:])


def _refusal(compact: str) -> InvalidPublicKeyError:
    """Text that starts as key text does but doesn't decode is a damaged key: a typo, a cut, or
    a character a chat added. Other text isn't a key."""
    if is_key_text(compact):
        return DamagedPublicKeyError(DAMAGED)

    return InvalidPublicKeyError(NOT_A_KEY)


def _payload_hash(body: bytes) -> bytes:
    return hashlib.sha256(HASH_LABEL + body).digest()[:HASH_SIZE]


def _locked(key: PrivateKey, passphrase: str, salt: bytes) -> bytes:
    """The private key file's bytes."""
    plain = bytes([VERSION, key.kind]) + key.seed
    sealed = AESGCM(_file_key(passphrase, salt)).encrypt(_NONCE, plain, _AAD)

    return salt + sealed


def _file_key(passphrase: str, salt: bytes) -> bytes:
    """Argon2id at Standard's profile, whatever the mode: nothing in the file records one."""
    return kdf.subkey(kdf.master_key(passphrase, salt), FILE_LABEL)


def _unlock_error(path: Path) -> UnlockError:
    return UnlockError(
        f"Couldn't unlock {path.name}. The passphrase is wrong, or this isn't a CipherStitch "
        "private key"
    )
