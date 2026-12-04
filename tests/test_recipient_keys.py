"""Recipient keys: the key text, fingerprints and the private key file."""

import errno
import hashlib
import hmac
import os
import re
import stat
import sys
import unicodedata
from pathlib import Path
from typing import NoReturn

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cipherstitch import kdf
from cipherstitch.errors import (
    CipherStitchError,
    DamagedPublicKeyError,
    InvalidPublicKeyError,
    NotAvailableError,
    UnlockError,
)
from cipherstitch.recipients import bech32, curve25519, kems, keys
from cipherstitch.recipients.keys import Kind, PrivateKey, PublicKey

from .test_kdf import PRODUCTION_MASTER_KEY, SALT

SEED = bytes(range(32))
PASSPHRASE = "pässwörd"  # noqa: S105
# The X25519 public key of SEED. Never regenerate it: hidden data depends on it.
X25519_PUBLIC_KEY = "fb148dd3afee6933a58b119f502972cea7e811556dfe93c90558d235e913671a"
# SEED's public key text and fingerprint. Never regenerate them: saved keys and the
# fingerprints people compared depend on them.
PUBLIC_KEY_TEXT = "ciphst1qyqlk9yd6wh7u6fn5k93r86s99evaflgz92kml5neyz43534ayfkwxkuwcx8z55lvyy"
FINGERPRINT = "958B 7F98 4163 A516 0A8E"
# SEED's private key file, locked with PASSPHRASE and SALT at Standard's Argon2id profile.
# Never regenerate it: hidden data depends on it.
PRIVATE_KEY_FILE = (
    "7373737373737373737373737373737356d44bb6136587f88d9838ba66b4aa28d8b9b20a6a91e4f565fb8bb5"
    "5e44d7a91e7a4b335702ca386106d2c45238e0791a73"
)
NOT_A_KEY = f"^{re.escape(keys.NOT_A_KEY)}$"
DAMAGED = f"^{re.escape(keys.DAMAGED)}$"
UNLOCK_ERROR = (
    r"^Couldn't unlock key\.cskey\. The passphrase is wrong, or this isn't a CipherStitch "
    r"private key$"
)
FILE_LABEL = b"cipherstitch private key file"


def key_text(
    key: bytes,
    *,
    prefix: str = "ciphst",
    version: int = 1,
    kind: int = 1,
    digest: bytes | None = None,
) -> str:
    """Key text as docs/format.md#recipient-keys builds it, with any field changed."""
    body = bytes([version, kind]) + key

    if digest is None:
        digest = hashlib.sha256(b"cipherstitch public key" + body).digest()[:4]

    return bech32.encode(prefix, body + digest)


def locked(plain: bytes, salt: bytes = SALT) -> bytes:
    """A private key file as docs/format.md#recipient-keys builds it, around any plaintext."""
    file_key = kdf.subkey(kdf.master_key(PASSPHRASE, salt), FILE_LABEL.decode())

    return salt + AESGCM(file_key).encrypt(bytes(12), plain, FILE_LABEL)


def hkdf_sha256(key: bytes, info: bytes) -> bytes:
    """32 bytes of HKDF-SHA256 with no salt, from the standard library alone."""
    prk = hmac.new(bytes(32), key, hashlib.sha256).digest()

    return hmac.new(prk, info + bytes([1]), hashlib.sha256).digest()


@pytest.fixture
def private_key() -> PrivateKey:
    return PrivateKey(Kind.CLASSICAL, SEED)


@pytest.fixture
def public_key(private_key: PrivateKey) -> PublicKey:
    return private_key.public_key()


def test_the_x25519_derivation_is_frozen(private_key: PrivateKey) -> None:
    seed_key = hkdf_sha256(SEED, b"cipherstitch private key x25519")
    expected = X25519PrivateKey.from_private_bytes(seed_key).public_key().public_bytes_raw()

    assert private_key.public_key().key.hex() == X25519_PUBLIC_KEY
    assert private_key.public_key().key == expected
    assert private_key.x25519().private_bytes_raw() == seed_key


def test_the_public_key_text_is_frozen(public_key: PublicKey) -> None:
    assert public_key.text == PUBLIC_KEY_TEXT
    assert public_key.text == key_text(bytes.fromhex(X25519_PUBLIC_KEY))
    assert keys.parse_public_key(PUBLIC_KEY_TEXT) == public_key


def test_the_fingerprint_is_frozen(public_key: PublicKey) -> None:
    digest = hashlib.sha256(b"cipherstitch fingerprint" + bytes([1]) + public_key.key).digest()

    assert public_key.fingerprint == FINGERPRINT
    assert public_key.fingerprint.replace(" ", "") == digest[:10].hex().upper()


def test_the_private_key_file_is_frozen(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Unlocked at Standard's real Argon2id profile."""
    monkeypatch.undo()  # drop the fast profile of conftest.py
    path = tmp_path / "key.cskey"
    path.write_bytes(bytes.fromhex(PRIVATE_KEY_FILE))

    assert keys.unlock(path, PASSPHRASE) == PrivateKey(Kind.CLASSICAL, SEED)


def test_the_private_key_file_is_the_documented_construction() -> None:
    """Its salt is test_kdf's, so the master key is test_kdf's frozen one."""
    data = bytes.fromhex(PRIVATE_KEY_FILE)
    file_key = hkdf_sha256(PRODUCTION_MASTER_KEY, FILE_LABEL)

    assert len(data) == keys.FILE_SIZE == 66
    assert data[:16] == SALT
    assert AESGCM(file_key).decrypt(bytes(12), data[16:], FILE_LABEL) == bytes([1, 1]) + SEED


def test_fingerprints_are_five_groups_of_four_hex_digits() -> None:
    fingerprints = {keys.new_private_key().public_key().fingerprint for _ in range(20)}

    assert len(fingerprints) == 20

    for fingerprint in fingerprints:
        assert re.fullmatch(r"([0-9A-F]{4} ){4}[0-9A-F]{4}", fingerprint)


def test_a_private_key_round_trips_through_its_file(tmp_path: Path) -> None:
    path = tmp_path / "key.cskey"
    created = keys.create_private_key(path, PASSPHRASE)

    assert created.kind is Kind.CLASSICAL
    assert len(path.read_bytes()) == keys.FILE_SIZE
    assert keys.unlock(path, PASSPHRASE) == created

    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_new_private_keys_are_random(tmp_path: Path) -> None:
    first = keys.create_private_key(tmp_path / "first.cskey", PASSPHRASE)
    second = keys.create_private_key(tmp_path / "second.cskey", PASSPHRASE)
    salts = {(tmp_path / name).read_bytes()[:16] for name in ("first.cskey", "second.cskey")}

    assert first.seed != second.seed
    assert len(salts) == 2


def test_the_passphrase_is_nfc_normalized(tmp_path: Path) -> None:
    path = tmp_path / "key.cskey"
    created = keys.create_private_key(path, unicodedata.normalize("NFC", PASSPHRASE))

    assert keys.unlock(path, unicodedata.normalize("NFD", PASSPHRASE)) == created


def test_the_seed_stays_out_of_the_repr(private_key: PrivateKey) -> None:
    assert SEED.hex() not in repr(private_key)
    assert repr(SEED) not in repr(private_key)


def test_a_public_key_round_trips_through_its_text_and_file(
    public_key: PublicKey, tmp_path: Path
) -> None:
    path = tmp_path / "anna.cspub"
    keys.save_public_key(path, public_key)

    assert path.read_bytes() == f"{PUBLIC_KEY_TEXT}\n".encode()
    assert keys.read_public_key(path) == public_key
    assert keys.parse_public_key(public_key.text) == public_key


def test_both_sides_of_an_exchange_agree(private_key: PrivateKey, public_key: PublicKey) -> None:
    sent = kems.exchange_with(public_key.x25519())

    assert kems.exchange_from(sent.stored, private_key.x25519()) == sent


@pytest.mark.parametrize(
    "pasted",
    [
        f"  {PUBLIC_KEY_TEXT}\n",
        "\n".join(PUBLIC_KEY_TEXT[i : i + 16] for i in range(0, len(PUBLIC_KEY_TEXT), 16)),
        f"{PUBLIC_KEY_TEXT[:20]}\t{PUBLIC_KEY_TEXT[20:40]}\r\n{PUBLIC_KEY_TEXT[40:]}",
        f"{PUBLIC_KEY_TEXT[:30]}{chr(0xA0)}{PUBLIC_KEY_TEXT[30:]}",
        PUBLIC_KEY_TEXT.upper(),
        PUBLIC_KEY_TEXT.capitalize(),
    ],
)
def test_pasted_text_is_read(public_key: PublicKey, pasted: str) -> None:
    """Chats wrap long lines, add spaces and may capitalize the first letter."""
    assert keys.parse_public_key(pasted) == public_key


def test_the_text_length_is_capped_before_decoding(public_key: PublicKey) -> None:
    padded = " " * (keys.MAX_TEXT_LENGTH - len(PUBLIC_KEY_TEXT)) + PUBLIC_KEY_TEXT

    assert keys.parse_public_key(padded) == public_key

    with pytest.raises(InvalidPublicKeyError, match=NOT_A_KEY):
        keys.parse_public_key(f" {padded}")


@pytest.mark.parametrize(
    "text",
    [
        "",
        "hello",
        "ciphst",
        f"{chr(0xE9)}{PUBLIC_KEY_TEXT}",
        bech32.encode("age", bytes.fromhex(X25519_PUBLIC_KEY)),
        key_text(bytes.fromhex(X25519_PUBLIC_KEY), prefix="age"),
        key_text(bytes.fromhex(X25519_PUBLIC_KEY), kind=2),  # a classical prefix
        key_text(bytes(1248), prefix="ciphstpq", kind=1),
        key_text(bytes.fromhex(X25519_PUBLIC_KEY), kind=3),
        key_text(bytes.fromhex(X25519_PUBLIC_KEY)[:31]),
        key_text(bytes.fromhex(X25519_PUBLIC_KEY) + bytes(1)),
        bech32.encode("ciphst", bytes([1, 1, 0, 0, 0])),  # shorter than a hash
    ],
)
def test_text_that_isnt_a_public_key_is_refused(text: str) -> None:
    with pytest.raises(InvalidPublicKeyError, match=NOT_A_KEY) as caught:
        keys.parse_public_key(text)

    assert not isinstance(caught.value, DamagedPublicKeyError)


def changed_at(position: int, replacement: str) -> str:
    return PUBLIC_KEY_TEXT[:position] + replacement + PUBLIC_KEY_TEXT[position + 1 :]


KEY_START = len("ciphst1")


@pytest.mark.parametrize(
    "text",
    [
        changed_at(KEY_START + 10, "x" if PUBLIC_KEY_TEXT[KEY_START + 10] != "x" else "y"),
        changed_at(KEY_START + 10, "o"),  # outside Bech32's alphabet
        changed_at(KEY_START + 10, f"{PUBLIC_KEY_TEXT[KEY_START + 10]}-"),
        changed_at(KEY_START + 10, f"{PUBLIC_KEY_TEXT[KEY_START + 10]}{chr(0x2011)}"),
        f"{PUBLIC_KEY_TEXT}{chr(0xE9)}",
        PUBLIC_KEY_TEXT[:-1],
        "ciphst1qyq",
        "ciphst1",
        key_text(bytes(1248), prefix="ciphstpq", kind=2)[:-1],
    ],
)
def test_typos_and_cuts_in_key_text_read_as_damage(text: str) -> None:
    """A changed character, one a chat added (a hyphen, a non-ASCII one), or a cut."""
    with pytest.raises(DamagedPublicKeyError, match=DAMAGED):
        keys.parse_public_key(text)


def test_a_bad_checksum_without_our_prefix_isnt_a_key() -> None:
    text = bech32.encode("age", bytes.fromhex(X25519_PUBLIC_KEY))
    text = text[:-1] + ("q" if text[-1] != "q" else "p")

    with pytest.raises(InvalidPublicKeyError, match=NOT_A_KEY) as caught:
        keys.parse_public_key(text)

    assert not isinstance(caught.value, DamagedPublicKeyError)


def test_a_wrong_payload_hash_reads_as_damage() -> None:
    text = key_text(bytes.fromhex(X25519_PUBLIC_KEY), digest=bytes(4))

    with pytest.raises(DamagedPublicKeyError, match=DAMAGED):
        keys.parse_public_key(text)


def test_the_payload_hash_catches_what_the_checksum_misses() -> None:
    """Two equal changes 1023 characters apart keep a Bech32m checksum valid."""
    text = key_text(bytes(range(256)) * 5, prefix="ciphstpq", kind=2)
    first = len("ciphstpq1") + 10
    changed = list(text)

    for position in (first, first + 1023):
        changed[position] = bech32.CHARSET[bech32.CHARSET.index(text[position]) ^ 1]

    damaged = "".join(changed)
    bech32.decode(damaged)  # the checksum still matches

    with pytest.raises(DamagedPublicKeyError, match=DAMAGED):
        keys.parse_public_key(damaged)


def test_a_newer_version_is_refused() -> None:
    text = key_text(bytes.fromhex(X25519_PUBLIC_KEY), version=2)

    with pytest.raises(NotAvailableError, match=f"^{keys.NEWER_PUBLIC_KEY}$"):
        keys.parse_public_key(text)


def test_post_quantum_keys_are_refused_for_now(tmp_path: Path) -> None:
    text = key_text(bytes(1248), prefix="ciphstpq", kind=2)
    path = tmp_path / "key.cskey"

    with pytest.raises(NotAvailableError, match=f"^{keys.POST_QUANTUM_UNAVAILABLE}$"):
        keys.parse_public_key(text)

    with pytest.raises(NotAvailableError, match=f"^{keys.POST_QUANTUM_UNAVAILABLE}$"):
        keys.new_private_key(Kind.POST_QUANTUM)

    with pytest.raises(NotAvailableError, match=f"^{keys.POST_QUANTUM_UNAVAILABLE}$"):
        keys.create_private_key(path, PASSPHRASE, Kind.POST_QUANTUM)

    assert not path.exists()
    path.write_bytes(locked(bytes([1, 2]) + SEED))

    with pytest.raises(NotAvailableError, match=f"^{keys.POST_QUANTUM_UNAVAILABLE}$"):
        keys.unlock(path, PASSPHRASE)


VECTOR_KEY = bytes.fromhex(X25519_PUBLIC_KEY)


def twist_point() -> int:
    return next(u for u in range(2, 100) if curve25519._square_root(curve25519._curve(u)) is None)


def torsion_variants(key: bytes) -> list[bytes]:
    """``key`` plus each point of order 2, 4 or 8: canonical, on the curve, not of small
    order, and with the same X25519 secrets as ``key``."""
    u = int.from_bytes(key, "little")
    v = curve25519._square_root(curve25519._curve(u))
    assert v is not None
    points = [curve25519._add((u, v), torsion) for torsion in curve25519._TORSION[1:]]

    return [point[0].to_bytes(32, "little") for point in points if point is not None]


BAD_KEYS = {
    "all zero": bytes(32),
    # X25519 would take both as other keys: the first as without its top bit, the second as
    # the base point.
    "top bit set": VECTOR_KEY[:31] + bytes([VECTOR_KEY[31] | 0x80]),
    "above p": (curve25519.P + 9).to_bytes(32, "little"),
    "on the twist": twist_point().to_bytes(32, "little"),
    **{f"torsion component {index}": key for index, key in enumerate(torsion_variants(VECTOR_KEY))},
    **{
        f"small order {index}": u.to_bytes(32, "little")
        for index, u in enumerate(sorted(curve25519._SMALL_ORDER))
    },
}


@pytest.mark.parametrize("key", BAD_KEYS.values(), ids=BAD_KEYS.keys())
def test_keys_no_recipient_can_have_are_refused(key: bytes) -> None:
    assert not curve25519.is_public_key(key)

    with pytest.raises(InvalidPublicKeyError, match=NOT_A_KEY):
        keys.parse_public_key(key_text(key))

    with pytest.raises(InvalidPublicKeyError, match=NOT_A_KEY):
        PublicKey(Kind.CLASSICAL, key)


def test_a_seed_has_a_fixed_size() -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        PrivateKey(Kind.CLASSICAL, bytes(31))


def test_a_wrong_passphrase_and_a_file_that_isnt_a_key_give_one_error(tmp_path: Path) -> None:
    path = tmp_path / "key.cskey"
    keys.create_private_key(path, PASSPHRASE)

    with pytest.raises(UnlockError, match=UNLOCK_ERROR):
        keys.unlock(path, "another passphrase")

    for data in (b"", os.urandom(65), os.urandom(66), os.urandom(67), path.read_bytes() + b"\n"):
        path.write_bytes(data)

        with pytest.raises(UnlockError, match=UNLOCK_ERROR):
            keys.unlock(path, PASSPHRASE)


@pytest.mark.parametrize("plain", [bytes([2, 1]) + SEED, bytes([1, 3]) + SEED])
def test_a_newer_private_key_file_is_refused(tmp_path: Path, plain: bytes) -> None:
    path = tmp_path / "key.cskey"
    path.write_bytes(locked(plain))

    with pytest.raises(NotAvailableError, match=r"^key\.cskey needs a newer version of"):
        keys.unlock(path, PASSPHRASE)


def test_missing_files_keep_their_error(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        keys.unlock(tmp_path / "missing.cskey", PASSPHRASE)

    with pytest.raises(FileNotFoundError):
        keys.read_public_key(tmp_path / "missing.cspub")


def test_a_folder_is_no_key(tmp_path: Path) -> None:
    folder = tmp_path / "keys"
    folder.mkdir()

    with pytest.raises(CipherStitchError, match=r"^Private key keys is a folder, not a file$"):
        keys.unlock(folder, PASSPHRASE)

    with pytest.raises(CipherStitchError, match=r"^Public key keys is a folder, not a file$"):
        keys.read_public_key(folder)


def test_key_files_never_replace_a_file_or_follow_a_link(
    public_key: PublicKey, tmp_path: Path
) -> None:
    path = tmp_path / "key.cskey"
    path.write_bytes(b"kept")

    with pytest.raises(CipherStitchError, match=r"^key\.cskey already exists$"):
        keys.create_private_key(path, PASSPHRASE)

    with pytest.raises(CipherStitchError, match=r"^key\.cskey already exists$"):
        keys.save_public_key(path, public_key)

    assert path.read_bytes() == b"kept"

    if sys.platform == "win32":  # symlinks need a privilege on Windows
        return

    link = tmp_path / "link.cspub"
    link.symlink_to(tmp_path / "nowhere.cspub")

    with pytest.raises(CipherStitchError, match="already exists"):
        keys.save_public_key(link, public_key)

    assert not (tmp_path / "nowhere.cspub").exists()


def test_a_failed_write_leaves_no_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def full(descriptor: int, _mode: str) -> NoReturn:
        os.close(descriptor)
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(os, "fdopen", full)
    path = tmp_path / "key.cskey"

    with pytest.raises(OSError, match="No space left"):
        keys.create_private_key(path, PASSPHRASE)

    assert not path.exists()


def test_a_public_key_file_may_start_with_a_byte_order_mark(
    public_key: PublicKey, tmp_path: Path
) -> None:
    path = tmp_path / "anna.cspub"
    path.write_bytes(f"{chr(0xFEFF)}{PUBLIC_KEY_TEXT}\r\n".encode())

    assert keys.read_public_key(path) == public_key


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\xff\xfe not text",
        key_text(bytes.fromhex(X25519_PUBLIC_KEY), kind=2).encode(),
        b" " * keys.MAX_TEXT_LENGTH + PUBLIC_KEY_TEXT.encode(),
    ],
)
def test_a_file_that_isnt_a_public_key_is_named(tmp_path: Path, data: bytes) -> None:
    path = tmp_path / "anna.cspub"
    path.write_bytes(data)

    with pytest.raises(InvalidPublicKeyError, match=r"^anna\.cspub isn't a CipherStitch public"):
        keys.read_public_key(path)


def test_a_damaged_public_key_file_is_named(tmp_path: Path) -> None:
    path = tmp_path / "anna.cspub"
    path.write_text(key_text(bytes.fromhex(X25519_PUBLIC_KEY), digest=bytes(4)))

    with pytest.raises(
        DamagedPublicKeyError, match=r"^anna\.cspub is damaged and its checksum doesn't match$"
    ):
        keys.read_public_key(path)
