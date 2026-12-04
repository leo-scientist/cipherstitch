"""Elligator 2 on Curve25519: the map, the representatives and why the stored bytes look
random."""

import hashlib

import numpy as np
import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from cipherstitch.recipients import curve25519
from cipherstitch.recipients.curve25519 import A, P, Point

# RFC 9380, Appendix J.4.2 (curve25519_XMD:SHA-512_ELL2_NU_): u[0] and Q = map_to_curve(u[0]).
RFC_9380_MAP = [
    (
        "608d892b641f0328523802a6603427c26e55e6f27e71a91a478148d45b5093cd",
        "51125222da5e763d97f3c10fcc92ea6860b9ccbbd2eb1285728f566721c1e65b",
        "343d2204f812d3dfc5304a5808c6c0d81a903a5d228b342442aa3c9ba5520a3d",
    ),
    (
        "46f5b22494bfeaa7f232cc8d054be68561af50230234d7d1d63d1d9abeca8da5",
        "7d56d1e08cb0ccb92baf069c18c49bb5a0dcd927eff8dcf75ca921ef7f3e6eeb",
        "404d9a7dc25c9c05c44ab9a94590e7c3fe2dcec74533a0b24b188a5d5dacf429",
    ),
    (
        "235fe40c443766ce7e18111c33862d66c3b33267efa50d50f9e8e5d252a40aaa",
        "3fbe66b9c9883d79e8407150e7c2a1c8680bee496c62fabe4619a72b3cabe90f",
        "08ec476147c9a0a3ff312d303dbbd076abb7551e5fce82b48ab14b433f8d0a7b",
    ),
    (
        "001e92a544463bda9bd04ddbe3d6eed248f82de32f522669efc5ddce95f46f5b",
        "227e0bb89de700385d19ec40e857db6e6a3e634b1c32962f370d26f84ff19683",
        "5f86ff3851d262727326a32c1bf7655a03665830fa7f1b8b1e5a09d85bc66e4a",
    ),
    (
        "1a68a1af9f663592291af987203393f707305c7bac9c8d63d6a729bdc553dc19",
        "3bcd651ee54d5f7b6013898aab251ee8ecc0688166fce6e9548d38472f6bd196",
        "1bb36ad9197299f111b4ef21271c41f4b7ecf5543db8bb5931307ebdb2eaa465",
    ),
]
SAMPLES = 600
SUBGROUP_SAMPLES = 400  # each check is a 253-step ladder


def private_key(index: int) -> X25519PrivateKey:
    return X25519PrivateKey.from_private_bytes(hashlib.sha256(b"key %d" % index).digest())


def public_key(index: int) -> bytes:
    return private_key(index).public_key().public_bytes_raw()


@pytest.fixture
def fixed_randomness(monkeypatch: pytest.MonkeyPatch) -> None:
    """The padding, torsion and branch draws from a seeded generator, so that the statistics
    below never flake."""
    rng = np.random.default_rng(seed=25519)
    monkeypatch.setattr(curve25519, "_random_bits", lambda count: int(rng.integers(1 << count)))


def encoded_keys(count: int) -> list[curve25519.Encoded]:
    found = (curve25519.encode(public_key(i)) for i in range(4 * count))

    return [encoded for encoded in found if encoded is not None][:count]


def times(scalar: int, point: Point) -> Point:
    """``scalar`` · ``point`` by affine double-and-add: slow, and independent of the ladder."""
    result: Point = None

    for bit in reversed(range(scalar.bit_length())):
        result = curve25519._add(result, result)

        if (scalar >> bit) & 1:
            result = curve25519._add(result, point)

    return result


@pytest.mark.parametrize(("u", "x", "y"), RFC_9380_MAP)
def test_the_map_matches_rfc_9380(u: str, x: str, y: str) -> None:
    assert curve25519.elligator_map(int(u, 16)) == (int(x, 16), int(y, 16))


def test_the_torsion_points_are_the_eight_of_small_order() -> None:
    points = curve25519._TORSION

    assert len(set(points)) == 8
    assert points[0] is None

    for point in points[1:]:
        assert point is not None
        u, v = point
        assert v * v % P == curve25519._curve(u)

    generator = points[1]
    assert curve25519._add(points[4], points[4]) is None  # 8 · generator
    assert points[4] is not None  # 4 · generator
    assert curve25519._add(points[7], generator) is None


def test_the_ladder_agrees_with_affine_arithmetic() -> None:
    u = int.from_bytes(public_key(0), "little")
    v = curve25519._square_root(curve25519._curve(u))
    assert v is not None

    for torsion in curve25519._TORSION:
        point = curve25519._add((u, v), torsion)
        assert point is not None
        is_clean = times(curve25519.SUBGROUP_ORDER, point) is None

        assert is_clean == (torsion is None)
        assert curve25519._is_in_subgroup(point[0]) == is_clean


def test_the_subgroup_check_tells_clean_keys_from_dirty_ones() -> None:
    u = int.from_bytes(public_key(0), "little")
    v = curve25519._square_root(curve25519._curve(u))
    assert v is not None
    dirty = curve25519._add((u, v), curve25519._TORSION[1])

    assert curve25519._is_in_subgroup(u)
    assert dirty is not None
    assert not curve25519._is_in_subgroup(dirty[0])


@pytest.mark.usefixtures("fixed_randomness")
def test_a_representative_decodes_to_the_dirty_key() -> None:
    for encoded in encoded_keys(200):
        assert curve25519.decode(encoded.representative) == encoded.public_key


@pytest.mark.usefixtures("fixed_randomness")
def test_the_dirty_key_gives_the_same_x25519_secret() -> None:
    recipient = private_key(-1)
    changed = 0

    for index in range(80):
        ephemeral = private_key(index)
        clean = ephemeral.public_key().public_bytes_raw()
        encoded = curve25519.encode(clean)

        if encoded is None:
            continue

        changed += encoded.public_key != clean
        dirty = X25519PublicKey.from_public_bytes(encoded.public_key)
        assert recipient.exchange(dirty) == ephemeral.exchange(recipient.public_key())

    assert changed > 25  # 7 keys in 8 get a point of small order added


@pytest.mark.parametrize("is_even", [False, True])
def test_both_branches_map_back_to_the_point(is_even: bool) -> None:
    found = 0

    for index in range(200):
        u = int.from_bytes(public_key(index), "little")
        r = curve25519._representative(u, is_even=is_even)

        if r is None:
            assert curve25519._representative(u, is_even=not is_even) is None
            continue

        found += 1
        assert r <= (P - 1) // 2
        x, y = curve25519.elligator_map(r)
        assert x == u
        assert y % 2 == int(is_even is False)

    assert 60 < found < 140


@pytest.mark.usefixtures("fixed_randomness")
def test_about_half_the_keys_have_a_representative() -> None:
    results = [curve25519.encode(public_key(i)) for i in range(SAMPLES)]
    found = sum(encoded is not None for encoded in results)

    assert 0.44 * SAMPLES < found < 0.56 * SAMPLES


@pytest.mark.usefixtures("fixed_randomness")
def test_representatives_decode_to_the_whole_curve_as_random_bytes_do() -> None:
    """Clean keys are all in the prime-order subgroup. Random bytes decode there one time in
    8, and so must the stored keys."""
    count = SUBGROUP_SAMPLES
    stored = [curve25519.decode(e.representative) for e in encoded_keys(count)]
    in_subgroup = sum(curve25519._is_in_subgroup(int.from_bytes(u, "little")) for u in stored)
    random_bytes = [hashlib.sha256(b"random %d" % i).digest() for i in range(count)]
    random_in_subgroup = sum(
        curve25519._is_in_subgroup(int.from_bytes(curve25519.decode(r), "little"))
        for r in random_bytes
    )

    assert 0.07 * count < in_subgroup < 0.18 * count
    assert 0.07 * count < random_in_subgroup < 0.18 * count


@pytest.mark.usefixtures("fixed_randomness")
def test_every_bit_of_the_stored_key_is_balanced() -> None:
    """A bare key's top bit is always clear. A stored key's bits, the two of padding included,
    are each set about half the time."""
    stored = np.frombuffer(
        b"".join(e.representative for e in encoded_keys(SAMPLES)), np.uint8
    ).reshape(SAMPLES, curve25519.KEY_SIZE)
    shares = np.unpackbits(stored, axis=1, bitorder="little").mean(axis=0)

    assert np.all((shares > 0.4) & (shares < 0.6))
    assert all(public_key(i)[-1] < 0x80 for i in range(20))


def test_no_element_hits_the_rfcs_exceptional_case() -> None:
    """RFC 9380 handles Z · r² = −1, where the map would divide by zero. No r solves it here,
    so the module leaves that case out."""
    assert not curve25519._is_square(-curve25519._inverse(curve25519.Z) % P)


def test_points_without_a_representative_formula() -> None:
    assert curve25519._representative(0, is_even=False) is None
    assert curve25519._representative(P - A, is_even=True) is None


@pytest.mark.parametrize("index", range(1, 8))
def test_points_of_small_order_are_refused(index: int) -> None:
    point = curve25519._TORSION[index]
    assert point is not None

    with pytest.raises(ValueError, match="Not a Curve25519 public key"):
        curve25519.encode(point[0].to_bytes(32, "little"))


def test_the_padding_bits_are_ignored() -> None:
    representative = bytearray(hashlib.sha256(b"padding").digest())
    expected = curve25519.decode(bytes(representative))

    for top in (0x00, 0x40, 0x80, 0xC0):
        representative[-1] = (representative[-1] & 0x3F) | top
        assert curve25519.decode(bytes(representative)) == expected


def test_wrong_sizes_are_refused() -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        curve25519.decode(bytes(31))

    with pytest.raises(ValueError, match="32 bytes"):
        curve25519.encode(bytes(33))


def test_a_point_of_the_twist_is_refused() -> None:
    u = next(u for u in range(2, 100) if curve25519._square_root(curve25519._curve(u)) is None)

    with pytest.raises(ValueError, match="Not a Curve25519 public key"):
        curve25519.encode(u.to_bytes(32, "little"))


def test_generated_keys_are_public_keys() -> None:
    for index in range(20):
        assert curve25519.is_public_key(public_key(index))

    assert not curve25519.is_public_key(public_key(0)[:31])
