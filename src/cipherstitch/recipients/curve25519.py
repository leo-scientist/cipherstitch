"""Elligator 2 on Curve25519: an X25519 public key stored as 32 bytes that look random
(docs/format.md#recipient-frames).

A bare X25519 key gives itself away: its top bit is always clear, it is always on the curve
and never on the twist, and it is always in the prime-order subgroup. An Elligator 2
representative of a "dirty" key (the key plus a random point of order dividing 8) is uniform
over 256-bit strings, apart from 9 values in 2²⁵⁴.

Only public values come here: the ephemeral public key and fresh randomness. Secret scalars
stay in OpenSSL, so this pure-Python arithmetic, which is not constant-time, gives nothing away
about keys.
"""

import secrets
from dataclasses import dataclass
from typing import cast

P = 2**255 - 19
A = 486662
Z = 2  # RFC 9380's non-square for curve25519_XMD:SHA-512_ELL2
KEY_SIZE = 32
# The prime-order subgroup's order: the curve has 8 times as many points.
SUBGROUP_ORDER = 2**252 + 27742317777372353535851937790883648493
_A24 = (A - 2) // 4  # RFC 7748's a24
_SQRT_MINUS_ONE = pow(2, (P - 1) // 4, P)
_HALF = (P - 1) // 2  # representatives are the field elements up to it
_REPRESENTATIVE_BITS = 254
_REPRESENTATIVE_MASK = (1 << _REPRESENTATIVE_BITS) - 1
_PADDING_BITS = 8 * KEY_SIZE - _REPRESENTATIVE_BITS

Point = tuple[int, int] | None
"""An affine point (u, v) of Curve25519, ``None`` for the point at infinity."""

# A point of order 8. Its multiples are the curve's whole torsion subgroup.
_TORSION_GENERATOR = (
    325606250916557431795983626356110631294008115727848805560023387167927233504,
    32026303591712962751241307547882981359278212717910236697706316503764922500307,
)


@dataclass(frozen=True, slots=True)
class Encoded:
    """A public key ready to store: its ``representative``, and the dirty ``public_key`` it
    decodes to. Both sides of an exchange must use ``public_key``: it differs from the key it
    came from, but X25519 with any clamped private key gives the same secret for both."""

    representative: bytes
    public_key: bytes


def encode(public_key: bytes) -> Encoded | None:
    """``public_key`` (an X25519 public key) made dirty and encoded, or ``None`` when the dirty
    point has no representative, about every other time: the caller then tries a new key, so
    that the stored bytes stay uniform."""
    u = _field_element(public_key)
    v = _square_root(_curve(u))

    if v is None or u in _SMALL_ORDER:
        raise ValueError("Not a Curve25519 public key")

    # Never the point at infinity: only a point of small order cancels a torsion point.
    dirty = cast(tuple[int, int], _add((u, v), _TORSION[_random_bits(3)]))
    representative = _representative(dirty[0], is_even=bool(_random_bits(1)))

    if representative is None:
        return None

    stored = representative | (_random_bits(_PADDING_BITS) << _REPRESENTATIVE_BITS)

    return Encoded(stored.to_bytes(KEY_SIZE, "little"), dirty[0].to_bytes(KEY_SIZE, "little"))


def is_public_key(key: bytes) -> bool:
    """Whether ``key`` can be a recipient's X25519 public key: 32 bytes in canonical form
    (below p, so its top bit is clear: X25519 would take another encoding of the same point,
    which has another fingerprint), on the curve rather than its twist, and in the prime-order
    subgroup. A key plus a point of small order gives the same X25519 secrets but other bytes,
    which recipient frames bind, so nobody could reveal a file hidden for it."""
    if len(key) != KEY_SIZE:
        return False

    u = int.from_bytes(key, "little")

    return u < P and u not in _SMALL_ORDER and _is_square(_curve(u)) and _is_in_subgroup(u)


def decode(representative: bytes) -> bytes:
    """The public key that ``representative`` (any 32 bytes) stands for. Its top two bits
    are padding."""
    if len(representative) != KEY_SIZE:
        raise ValueError(f"A representative is {KEY_SIZE} bytes")

    r = int.from_bytes(representative, "little") & _REPRESENTATIVE_MASK
    u, _v = elligator_map(r)

    return u.to_bytes(KEY_SIZE, "little")


def elligator_map(r: int) -> tuple[int, int]:
    """RFC 9380's ``map_to_curve_elligator2`` for Curve25519 (J = A, K = 1, Z = 2): the point
    that field element ``r`` stands for."""
    # RFC 9380 sets Z · r² = −1 to 0 here. For Curve25519 it never happens: −1 / Z is not a
    # square mod p.
    tv1 = Z * r * r % P
    x1 = -A * _inverse(tv1 + 1) % P
    gx1 = _curve(x1)
    is_first = _is_square(gx1)
    x, y2 = (x1, gx1) if is_first else ((-x1 - A) % P, tv1 * gx1 % P)
    y = _square_root(y2) or 0  # Elligator 2 guarantees a root

    # sgn0: the first branch gives an odd v, the second an even one.
    if is_first != bool(y & 1):
        y = (P - y) % P

    return x, y


def _representative(u: int, *, is_even: bool) -> int | None:
    """The field element up to (p − 1) / 2 that :func:`elligator_map` takes to ``u``: through
    its first branch (odd v) or, ``is_even``, its second (even v). ``None`` if there is none,
    for about half the points; then there is none either way."""
    if is_even:  # x1 = −u − A, whose g is a non-square, so the map takes x2 = u
        numerator, denominator = -u, 2 * (u + A)
    else:  # x1 = u
        numerator, denominator = -(u + A), 2 * u

    if denominator % P == 0:
        return None

    r = _square_root(numerator * _inverse(denominator) % P)

    if r is None:
        return None

    return r if r <= _HALF else P - r


def _add(first: Point, second: Point) -> Point:
    """Affine addition on v² = u³ + A·u² + u."""
    if first is None:
        return second

    if second is None:
        return first

    (u1, v1), (u2, v2) = first, second

    if u1 == u2:
        if (v1 + v2) % P == 0:
            return None

        slope = (3 * u1 * u1 + 2 * A * u1 + 1) * _inverse(2 * v1) % P
    else:
        slope = (v2 - v1) * _inverse(u2 - u1) % P

    u3 = (slope * slope - A - u1 - u2) % P

    return u3, (slope * (u1 - u3) - v1) % P


def _field_element(public_key: bytes) -> int:
    if len(public_key) != KEY_SIZE:
        raise ValueError(f"An X25519 public key is {KEY_SIZE} bytes")

    return int.from_bytes(public_key, "little") % P


def _curve(u: int) -> int:
    return (u * u * u + A * u * u + u) % P


def _inverse(x: int) -> int:
    """1 / x, and 0 for 0 (RFC 9380's inv0)."""
    return pow(x, P - 2, P)


def _is_square(x: int) -> bool:
    return x % P == 0 or pow(x, _HALF, P) == 1


def _square_root(x: int) -> int | None:
    """A square root of ``x``, or ``None``. p ≡ 5 (mod 8)."""
    x %= P
    root = pow(x, (P + 3) // 8, P)

    if root * root % P == x:
        return root

    root = root * _SQRT_MINUS_ONE % P

    return root if root * root % P == x else None


def _is_in_subgroup(u: int) -> bool:
    """Whether the points with this u-coordinate have the subgroup's order: an x-only
    Montgomery ladder (RFC 7748) by that order lands on the point at infinity (Z = 0)."""
    x2, z2, x3, z3 = 1, 0, u, 1

    for bit in reversed(range(SUBGROUP_ORDER.bit_length())):
        is_set = (SUBGROUP_ORDER >> bit) & 1

        if is_set:
            x2, z2, x3, z3 = x3, z3, x2, z2

        a, b = (x2 + z2) % P, (x2 - z2) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3, z3 = (da + cb) ** 2 % P, u * (da - cb) ** 2 % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        x2, z2 = aa * bb % P, e * (aa + _A24 * e) % P

        if is_set:
            x2, z2, x3, z3 = x3, z3, x2, z2

    return z2 == 0


def _random_bits(count: int) -> int:
    return secrets.randbits(count)


def _torsion() -> tuple[Point, ...]:
    points: list[Point] = [None]

    for _ in range(7):
        points.append(_add(points[-1], _TORSION_GENERATOR))

    return tuple(points)


_TORSION = _torsion()
# The u-coordinates of the points of order dividing 8, the identity aside.
_SMALL_ORDER = frozenset(point[0] for point in _TORSION if point is not None)
