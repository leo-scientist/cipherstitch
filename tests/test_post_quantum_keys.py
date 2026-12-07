"""Post-quantum recipient keys (kind 2): the X25519 pair of a classical key from the same seed,
plus an X-Wing pair (docs/format.md#recipient-keys)."""

import hashlib
import sys
from pathlib import Path

import numpy as np
import pytest
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cipherstitch.errors import DamagedPublicKeyError, InvalidPublicKeyError, NotAvailableError
from cipherstitch.recipients import bech32, curve25519, kems, keys
from cipherstitch.recipients.keys import Kind, PrivateKey, PublicKey

from .test_kdf import PRODUCTION_MASTER_KEY, SALT
from .test_recipient_keys import (
    BAD_KEYS,
    FILE_LABEL,
    NOT_A_KEY,
    PASSPHRASE,
    SEED,
    X25519_PUBLIC_KEY,
    hkdf_sha256,
    key_text,
)

# SEED's post-quantum public key text and fingerprint. Never regenerate them: saved keys and
# the fingerprints people compared depend on them.
PUBLIC_KEY_TEXT = (
    "ciphstpq1qyp0k9yd6wh7u6fn5k93r86s99evaflgz92kml5neyz43534ayfkwxsc82352amzlhumqf5g2qraj4p"
    "9cpk589m6svnk48aurt74vl4v30r0gfjdux5rtq8s37nehnhd8snvrtrdw55x55e5qhc08xer3vhxrpezr6d8gkg"
    "hpnmd2fnfc4l7n6qw2smveg0trplyg392cjjmgwv900cfhjfepwde0ng0kg3ta35vayctg5tu4npcfjgpmfw8zu6"
    "65yne8mvtvy2ey2c3w29tlxgq9x4k7vyecqt2caytzvn23hzf8uwgr0deg8evsksx5g83gke3fmrms34esy5z9tz"
    "cu2ss2e9ujzw9ssfrzlupycz8x5050puvt2uvgkhz5udm52dtyjfu953l5znhuwje2hpn8fne2hpwk6rgs4782aa"
    "40mcvzn3qk9gd03umya28wg2npwss3xky7kc4sef5y9jyuhen4uud23y3lg36g5ryfx5zl6hvq2appswxfpqznj9"
    "ed45t4mmu2jjmytdjftqqtgjgksj26sqvhh9ehx38ajrzj2scf6tz3a5vxvr8xp0ku2w6uwul5n9j5694zwsfrtx"
    "dp25cafjx2ftxywatce7vzjttepdktgxvf8axys2kzvawjja3u6dqfjdclrjq30kmkq4use6mfsletvy2435u7y9"
    "s3wdnc6x8dn9u27qdag36ktmrvxsmxalr5jvyya63d2qvkxntp4ek5vygy335j2up34j46jrrpze2trgnh2rgrsp"
    "3sctcx0erxtr6xhhrd9s6muelpcvcgte5zcreqgxkm2s728rph2wtqsf2xfezpjmjvsgcjc9wke2gej2jc7wyt02"
    "0yj6kflyffrvfzrsvnl0znfsduuj7lp3zcauhs5hy57c2k0uvgkp3q2vtdtqfpqxptsr229yylgwpytq3s6chakn"
    "4hutc9z926yrnk6rxrks39jp2cfu6jef7y6j8y6a25rvvdl02cpvwwcjw03f2rhx9pqy6glm3cv3x32kv64jke9t"
    "jkttrv5vmdlxj3yk2j5ky0pcxqdekw0fjqhh7nsm97fjm23zgyx72nlvycx3xk4x4czx5t5mnqcspsrzegh9lrry"
    "y0yuuu89u9p32rehx3vvxgx9hqx0unxnmstenftluczgjr2kc89dyep6mjwtn427nd7c2ftt22mqy54ff8va3jas"
    "x5f9z8yhyyu3j59yapddq24wnq3l7wa4yj93mwasykdrsre2c3de2cfgrgjrqxdrjsut289kq27cwwn0gp3e48xk"
    "0atdh7eufts73z9h8gd9udf4j8xts02yrztfrcuu2v2w96zrxhu78radndfz7k4j3pz78evsp4tp4v66j0suhn36"
    "lxdrez2rzxkge9tc4f05tc3vxnwc7lxs6lmmenaduznqpjvxsrfgeu6sa4yvvgrfcgn44vjsnz4l65ge7r4wt42f"
    "phhurnrspq37ztsu2q8vfvg6h53xk2z7djdc8w7t9e7qek344xkhc5clk59gn4jn6xsevlrl9nexdnnrj76tkuxs"
    "gyrjjkuxr82k5wymy5qdyk2rxsx9xwrcev06jtg5aynraakdhdwj5uwq6gj30jgm6y666ed3xv3p2wpaqwe4kf3f"
    "kzkxhxaxxqvqrvy5zehpqzy2h7wjqtpj6hls8xdqhg7edpfpmtx6u54p02tmsps94qlf3kgmghx9x7xkpryf4pdx"
    "9fj3vwn7r76njmavtdfr3fm5c3ej3h0u36g0tndvktycy8xd32fz2fj9l26h3vvasu2fjuj26rk09wfllqz7apmp"
    "wf4dnxlvmdk0dhwn5389dtuz8z8f39unmtzn4wff4yy8sns50gjexzzhcp8pmuud9ampcvyd84xkhl9qsxdtpxup"
    "7fp03tf3lnrg4mvaadqwqn49yqsadvdd6r6659a9y798cyljg6ph5kujscz7h24r43el5axm5p6dxamc7pjg2r"
)
FINGERPRINT = "49F0 1877 021B B3D3 3469"
# SEED's post-quantum private key file, locked with PASSPHRASE and SALT at Standard's Argon2id
# profile. Never regenerate it: hidden data depends on it.
PRIVATE_KEY_FILE = (
    "7373737373737373737373737373737356d74bb6136587f88d9838ba66b4aa28d8b9b20a6a91e4f565fb8bb5"
    "5e44d7a91e7a8ce7bc2ee7ec29bfd54b1cbac14ba3f0"
)
CLASSICAL_SIZE = 32


@pytest.fixture
def private_key() -> PrivateKey:
    return PrivateKey(Kind.POST_QUANTUM, SEED)


@pytest.fixture
def public_key(private_key: PrivateKey) -> PublicKey:
    return private_key.public_key()


def test_the_derivations_are_frozen(private_key: PrivateKey, public_key: PublicKey) -> None:
    """The classical part is the classical key of the same seed; the X-Wing pair comes from
    the seed's own HKDF output, by the X-Wing draft."""
    xwing = kems.xwing_private_key(hkdf_sha256(SEED, b"cipherstitch private key xwing"))

    assert public_key.key[:CLASSICAL_SIZE].hex() == X25519_PUBLIC_KEY
    assert public_key.key[CLASSICAL_SIZE:] == xwing.public_key().public_bytes()
    assert private_key.x25519().private_bytes_raw() == _classical_bytes()
    assert public_key.x25519() == PrivateKey(Kind.CLASSICAL, SEED).public_key().x25519()


def test_the_public_key_text_is_frozen(public_key: PublicKey) -> None:
    assert public_key.text == PUBLIC_KEY_TEXT
    assert public_key.text == key_text(public_key.key, prefix="ciphstpq", kind=2)
    assert len(PUBLIC_KEY_TEXT) == 2022
    assert keys.parse_public_key(PUBLIC_KEY_TEXT) == public_key


def test_the_fingerprint_covers_the_whole_key(public_key: PublicKey) -> None:
    digest = hashlib.sha256(b"cipherstitch fingerprint" + bytes([2]) + public_key.key).digest()

    assert public_key.fingerprint == FINGERPRINT
    assert public_key.fingerprint.replace(" ", "") == digest[:10].hex().upper()
    assert public_key.fingerprint != PrivateKey(Kind.CLASSICAL, SEED).public_key().fingerprint


def test_the_private_key_file_is_frozen(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Unlocked at Standard's real Argon2id profile; the same layout as a classical key's file,
    with kind 2."""
    monkeypatch.undo()  # drop the fast profile of conftest.py
    path = tmp_path / "key.cskey"
    path.write_bytes(bytes.fromhex(PRIVATE_KEY_FILE))
    file_key = hkdf_sha256(PRODUCTION_MASTER_KEY, FILE_LABEL)
    data = bytes.fromhex(PRIVATE_KEY_FILE)

    assert keys.unlock(path, PASSPHRASE) == PrivateKey(Kind.POST_QUANTUM, SEED)
    assert len(data) == keys.FILE_SIZE
    assert data[:16] == SALT
    assert AESGCM(file_key).decrypt(bytes(12), data[16:], FILE_LABEL) == bytes([1, 2]) + SEED


def test_a_post_quantum_key_round_trips_through_its_files(tmp_path: Path) -> None:
    path = tmp_path / "key.cskey"
    created = keys.create_private_key(path, PASSPHRASE, Kind.POST_QUANTUM)
    public = created.public_key()
    public_path = tmp_path / "anna.cspub"
    keys.save_public_key(public_path, public)

    assert created.kind is Kind.POST_QUANTUM
    assert len(path.read_bytes()) == keys.FILE_SIZE
    assert keys.unlock(path, PASSPHRASE) == created
    assert keys.read_public_key(public_path) == public
    assert keys.is_key_text(public.text)


def test_pasted_text_with_line_breaks_is_read(public_key: PublicKey) -> None:
    wrapped = "\n".join(PUBLIC_KEY_TEXT[i : i + 64] for i in range(0, len(PUBLIC_KEY_TEXT), 64))

    assert keys.parse_public_key(f"  {wrapped}\r\n") == public_key
    assert keys.parse_public_key(PUBLIC_KEY_TEXT.upper()) == public_key


def test_the_payload_hash_catches_what_the_checksum_misses() -> None:
    """A post-quantum key is longer than Bech32m's 1023-character period."""
    first = len("ciphstpq1") + 10
    changed = list(PUBLIC_KEY_TEXT)

    for position in (first, first + 1023):
        changed[position] = bech32.CHARSET[bech32.CHARSET.index(PUBLIC_KEY_TEXT[position]) ^ 1]

    damaged = "".join(changed)
    bech32.decode(damaged)

    with pytest.raises(DamagedPublicKeyError):
        keys.parse_public_key(damaged)


def _classical_bytes() -> bytes:
    """The private X25519 key of the classical key of SEED."""
    return PrivateKey(Kind.CLASSICAL, SEED).x25519().private_bytes_raw()


def _with(
    public_key: PublicKey,
    *,
    classical: bytes | None = None,
    x25519: bytes | None = None,
    mlkem: bytes | None = None,
) -> bytes:
    """``public_key``'s key bytes with a part replaced."""
    key = public_key.key
    parts = [
        key[:CLASSICAL_SIZE] if classical is None else classical,
        key[CLASSICAL_SIZE:-CLASSICAL_SIZE] if mlkem is None else mlkem,
        key[-CLASSICAL_SIZE:] if x25519 is None else x25519,
    ]

    return b"".join(parts)


def _bad_keys(public_key: PublicKey) -> dict[str, bytes]:
    mlkem = bytearray(public_key.key[CLASSICAL_SIZE:-CLASSICAL_SIZE])
    mlkem[0], mlkem[1] = 0xFF, mlkem[1] | 0x0F  # a coefficient of 4095, past q

    return {
        "short": public_key.key[:-1],
        "long": public_key.key + bytes(1),
        "classical length": public_key.key[:CLASSICAL_SIZE],
        "ml-kem over the modulus": _with(public_key, mlkem=bytes(mlkem)),
        **{f"classical {name}": _with(public_key, classical=key) for name, key in BAD_KEYS.items()},
        **{f"x-wing {name}": _with(public_key, x25519=key) for name, key in BAD_KEYS.items()},
    }


def test_keys_no_recipient_can_have_are_refused(public_key: PublicKey) -> None:
    """Every part: both X25519 keys in canonical form, on the curve and in the prime-order
    subgroup, and the ML-KEM key through its encapsulation key check."""
    for name, key in _bad_keys(public_key).items():
        with pytest.raises(InvalidPublicKeyError, match=NOT_A_KEY) as caught:
            keys.parse_public_key(key_text(key, prefix="ciphstpq", kind=2))

        assert not isinstance(caught.value, DamagedPublicKeyError), name

        with pytest.raises(InvalidPublicKeyError, match=NOT_A_KEY):
            PublicKey(Kind.POST_QUANTUM, key)


def test_a_classical_key_has_no_post_quantum_part() -> None:
    classical = PrivateKey(Kind.CLASSICAL, SEED)

    with pytest.raises(NotAvailableError, match=f"^{keys.NO_POST_QUANTUM_PART}$"):
        classical.xwing()

    with pytest.raises(NotAvailableError, match=f"^{keys.NO_POST_QUANTUM_PART}$"):
        classical.public_key().xwing()


def test_kinds_and_prefixes_must_match(public_key: PublicKey) -> None:
    for text in (
        key_text(public_key.key, prefix="ciphst", kind=2),
        key_text(public_key.key, prefix="ciphstpq", kind=1),
        key_text(bytes.fromhex(X25519_PUBLIC_KEY), prefix="ciphstpq", kind=2),
    ):
        with pytest.raises(InvalidPublicKeyError, match=NOT_A_KEY):
            keys.parse_public_key(text)


def test_without_ml_kem_post_quantum_keys_are_unavailable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, private_key: PrivateKey
) -> None:
    """A build against an OpenSSL older than 3.5: a post-quantum key's text still reads, its
    classical part works and its private key unlocks, but its X-Wing part, its public key
    from the private key and a new one need ML-KEM."""
    path = tmp_path / "key.cskey"
    monkeypatch.setattr(backend, "mlkem_supported", lambda: False)
    unavailable = f"^{kems.MLKEM_UNAVAILABLE}$"
    public = keys.parse_public_key(PUBLIC_KEY_TEXT)

    assert public.kind is Kind.POST_QUANTUM
    assert public.x25519().public_bytes_raw().hex() == X25519_PUBLIC_KEY
    assert public.fingerprint == FINGERPRINT

    with pytest.raises(NotAvailableError, match=unavailable):
        public.xwing()

    with pytest.raises(NotAvailableError, match=unavailable):
        private_key.public_key()

    with pytest.raises(NotAvailableError, match=unavailable):
        keys.create_private_key(path, PASSPHRASE, Kind.POST_QUANTUM)

    assert not path.exists()
    assert private_key.x25519().private_bytes_raw() == _classical_bytes()
    assert keys.create_private_key(path, PASSPHRASE).kind is Kind.CLASSICAL


def test_the_ml_kem_check_refuses_what_cryptography_refuses(public_key: PublicKey) -> None:
    """FIPS 203 §7.2 in pure Python against OpenSSL's: one coefficient at q or above, in
    either half of a 3-byte pair, anywhere in t, and rho, which may be anything."""
    mlkem = public_key.key[CLASSICAL_SIZE:-CLASSICAL_SIZE]
    rng = np.random.default_rng(10)
    variants = [mlkem, bytes(1184), bytes([0xFF]) * 1184]
    variants += [rng.integers(0, 256, 1184, dtype=np.uint8).tobytes() for _ in range(50)]

    for index in (0, 1, 2, 383, 767, *rng.integers(0, 768, 20).tolist()):
        for value in (3327, 3328, 3329, 3330, 4095):
            variants.append(_with_coefficient(mlkem, int(index), value))

    variants += [mlkem[:1152] + bytes([0xFF]) * 32, mlkem[:1152] + bytes(32)]

    for data in variants:
        try:
            MLKEM768PublicKey.from_public_bytes(data)
        except ValueError:
            is_valid = False
        else:
            is_valid = True

        assert kems.is_mlkem_public_key(data) is is_valid


def _with_coefficient(mlkem: bytes, index: int, value: int) -> bytes:
    """``mlkem`` with the 12-bit coefficient ``index`` of t (ByteEncode₁₂) set to ``value``."""
    number = int.from_bytes(mlkem[:1152], "little")
    number = number & ~(0xFFF << (12 * index)) | value << (12 * index)

    return number.to_bytes(1152, "little") + mlkem[1152:]


def test_new_private_keys_take_the_kind_they_are_asked_for() -> None:
    """Which kinds a mode may create is the service's rule."""
    assert keys.new_private_key().kind is Kind.CLASSICAL
    assert keys.new_private_key(Kind.POST_QUANTUM).kind is Kind.POST_QUANTUM


@pytest.mark.skipif(sys.platform == "win32", reason="no file modes on Windows")
def test_the_file_is_only_its_owners(tmp_path: Path) -> None:
    path = tmp_path / "key.cskey"
    keys.create_private_key(path, PASSPHRASE, Kind.POST_QUANTUM)

    assert path.stat().st_mode & 0o777 == 0o600


def test_every_small_order_x_wing_key_is_refused(public_key: PublicKey) -> None:
    for u in sorted(curve25519._SMALL_ORDER):
        with pytest.raises(InvalidPublicKeyError):
            PublicKey(Kind.POST_QUANTUM, _with(public_key, x25519=u.to_bytes(32, "little")))
