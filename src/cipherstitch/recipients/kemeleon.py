"""Kemeleon's alternate ciphertext encoding for ML-KEM-768, ``EncodeCtxtR`` and
``DecodeCtxtR`` of draft-irtf-cfrg-kemeleon-02, §5.1 (docs/format.md#post-quantum-frames).

An ML-KEM ciphertext is not uniform: its 10-bit coefficients of ``c1`` come from compressing
values mod q = 3329, which don't split evenly into 1024 bins. The encoding takes each
coefficient back to a random value that compresses to it, packs all 768 of them as one
base-q integer, and stores that integer in 1124 bytes whose 6 unused top bits are random.
``c2`` stays as it is, after a rejection that evens out its 4-bit coefficients. About 23% of
ciphertexts fail and the writer encapsulates again, which keeps the output uniform.

Only public values come here: a ciphertext, which is stored, and fresh randomness, which is
never kept. Decoding takes any 1252 bytes to a ciphertext, and ML-KEM's implicit rejection turns
one nobody encapsulated into a secret nobody shares.
"""

import secrets

Q = 3329
_N = 256  # coefficients of a polynomial
_K = 3  # polynomials of c1
_DU = 10  # bits of a c1 coefficient
_DV = 4  # bits of a c2 coefficient
_C1_SIZE = _K * _N * _DU // 8
_C2_SIZE = _N * _DV // 8
CIPHERTEXT_SIZE = _C1_SIZE + _C2_SIZE  # ML-KEM-768's, 1088
# floor(log2(q^768)) = 8986: a value below q^768 whose bit b is clear fits in b bits. That bit
# is the draft's msb(r), the one VectorEncodeR rejects.
_VALUE_BITS = (Q ** (_K * _N)).bit_length() - 1
_UNUSED_BITS = 8 - _VALUE_BITS % 8  # IntegerRandomizeUnused's x, 6
_VALUE_SIZE = (_VALUE_BITS + _UNUSED_BITS) // 8  # 1124
_UNUSED_MASK = 0xFF << (8 - _UNUSED_BITS) & 0xFF
_VALUE_MASK = (1 << _VALUE_BITS) - 1
ENCODED_SIZE = _VALUE_SIZE + _C2_SIZE  # 1252
# A zero c2 coefficient is rejected with probability 1 / ceil(q / 2^dv): 209 values of Z_q
# compress to 0, 208 to every other value.
_ZERO_REJECTION = -(-Q // (1 << _DV))


def encode_ciphertext(ciphertext: bytes) -> bytes | None:
    """``EncodeCtxtR``: the 1252 bytes that stand for an ML-KEM-768 ``ciphertext``, or
    ``None`` when the encoding fails, about 23% of the time: then the caller encapsulates
    again, since trying the same ciphertext again would bias the output."""
    if len(ciphertext) != CIPHERTEXT_SIZE:
        raise ValueError(f"An ML-KEM-768 ciphertext is {CIPHERTEXT_SIZE} bytes")

    preimages = [_sample_preimage(c) for c in _unpacked(ciphertext[:_C1_SIZE], _DU)]
    value = 0

    for preimage in reversed(preimages):  # the first coefficient is the lowest digit
        value = value * Q + preimage

    if value >> _VALUE_BITS:
        return None

    stored = bytearray(value.to_bytes(_VALUE_SIZE, "big"))
    stored[0] |= _random_below(256) & _UNUSED_MASK
    c2 = ciphertext[_C1_SIZE:]

    for coefficient in _unpacked(c2, _DV):
        if coefficient == 0 and _random_below(_ZERO_REJECTION) == 0:
            return None

    return bytes(stored) + c2


def decode_ciphertext(data: bytes) -> bytes:
    """``DecodeCtxtR``: the ML-KEM-768 ciphertext that ``data`` (any 1252 bytes) stands for.
    Raises ``ValueError`` only for another length."""
    if len(data) != ENCODED_SIZE:
        raise ValueError(f"An encoded ciphertext is {ENCODED_SIZE} bytes")

    value = int.from_bytes(data[:_VALUE_SIZE], "big") & _VALUE_MASK  # below q^768
    coefficients = []

    for _ in range(_K * _N):
        value, coefficient = divmod(value, Q)
        coefficients.append(_compress(coefficient, _DU))

    return _packed(coefficients, _DU) + data[_VALUE_SIZE:]


def _sample_preimage(c: int) -> int:
    """``SamplePreimage`` for du = 10: a uniform value of Z_q that compresses to ``c``. Each
    ``c`` has 3 or 4 of them around its decompressed value, which wrap around q at the ends."""
    u = _decompress(c, _DU)

    if _compress((u + 2) % Q, _DU) == c:
        offset = _random_below(4) - 1  # -1, 0, 1, 2
    elif _compress((u - 2) % Q, _DU) == c:
        offset = _random_below(4) - 2  # -2, -1, 0, 1
    else:
        offset = _random_below(3) - 1  # -1, 0, 1

    return (u + offset) % Q


def _compress(x: int, bits: int) -> int:
    """FIPS 203's Compress_d: round(2^d · x / q) mod 2^d. q is odd, so no value is a tie."""
    return ((x << (bits + 1)) + Q) // (2 * Q) & ((1 << bits) - 1)


def _decompress(y: int, bits: int) -> int:
    """FIPS 203's Decompress_d: round(q · y / 2^d), a tie rounding up."""
    return (Q * y + (1 << (bits - 1))) >> bits


def _unpacked(data: bytes, bits: int) -> list[int]:
    """FIPS 203's ByteDecode_d for d < 12: ``bits``-bit values, the first in the lowest bits."""
    number = int.from_bytes(data, "little")
    mask = (1 << bits) - 1

    return [(number >> (bits * index)) & mask for index in range(len(data) * 8 // bits)]


def _packed(values: list[int], bits: int) -> bytes:
    """FIPS 203's ByteEncode_d, the inverse of :func:`_unpacked`."""
    number = 0

    for value in reversed(values):
        number = number << bits | value

    return number.to_bytes(len(values) * bits // 8, "little")


def _random_below(bound: int) -> int:
    return secrets.randbelow(bound)
