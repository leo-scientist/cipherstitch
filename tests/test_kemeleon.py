"""Kemeleon's alternate ciphertext encoding for ML-KEM-768 (draft-irtf-cfrg-kemeleon-02, §5.1):
FIPS 203's rounding, the preimages, our frozen reading of the draft, round trips through
OpenSSL's ML-KEM, hostile input, and the uniformity of the output on seeded draws."""

import hashlib
from collections.abc import Callable
from fractions import Fraction

import numpy as np
import pytest
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

from cipherstitch.recipients import kemeleon

from .test_xwing import XWING_VECTORS

Q = 3329
# The ML-KEM ciphertext of draft-connolly-cfrg-xwing-kem-11's first vector, and its encoding
# with the draws of Draws(b"kemeleon vector 0"). Never regenerate it: hidden data depends on
# this reading of the draft.
CIPHERTEXT = bytes.fromhex(XWING_VECTORS[0]["ct"])[: kemeleon.CIPHERTEXT_SIZE]
ENCODED = (
    "c607fae8738a76abf16aa348e4772d22b1e6de2ee516183a15569332403cf6bbd60350ad5a8fc44536f1e64d"
    "e492ee1bbed5273eff52ee7fbda4a3f7b62b8e9ee9cb84f1b76fc0f6db4943e6c860dfaef79ece75e70e65df"
    "2800398609da91b5b3476cc43e430c41989038b0f7b99c0739a4e11f08ed7fd75380c7652c99ae68be148454"
    "ee36c8fefb0820b98ec1095b4c75a57109415d4b0702cd0f32ea68582dcbf13067f58e7fe1ecc4abc58c3304"
    "7b439f0c6a80c192973cc8767d6766571155f15edd0867f37056adc0d1f4c66657d2c46071b619cddeaaf285"
    "0d02b91b8ec29fe927eb11dfbf478dde52de7c14915bffe0af1dc47f35bb52ab57fdd4e02b2a74b978d695a0"
    "318feedd7ed9b292fd61e1ce564d30bc0a5fbc33c9eca0f6f360a5c9b619eb03e53619c919a615212538d9ee"
    "fe6e0d405c769d6927ecaaeabd31d471cfdabec971a59f1e407cf3ff818c2fa2aa22cde95c6f2a35e2abf389"
    "a0d038a025966bf99f600cc6233e38bc4b17627331351cfb7b1049db26dd67e6e2b8223277d5a859864d871e"
    "c8bd128e2c8a9eda4a446a1fe36bfa24812d49f4067f86b8e12d3da7e7a85a3ec338f96fda6e67b310b78773"
    "1dddbbb859c00a0bcad710c9a15bf619d8e38b4d8708d70cbaab5ae18d84a3806d074e6ebd3cae9884a3847b"
    "c1ebcb2e84402a93ccfca33352e1e6da71a5199da6f5feb97476e5e685788cf5c753bde237e845025eb230b5"
    "82f710670080d1c61ff60bf910aaa144bbffafc4f2514e1b467282335bbaa19600895fc1a3767a59596256c6"
    "8f814108808156510a6717af3119fe34d3d5b4590e4947a3e270418626f1336c32bec60973e17c6e0759b045"
    "77e71e1f0c2fe5cb37769489edae12c05c652dadbd8f8ee4aac18bd2ef6d76a1efc5239ec324acf16d37bd09"
    "80f561bdea728443c1977c3d851fb3f94d68dfb8729f323979ca449c636afd13d37ad22f7474536153f96120"
    "a85954e8ea701e10ba0b9b1f19cc2435b92551b3d4e50c5e087f29a7a8bfdeb2bc39081ed0bbe9d9aa490c8d"
    "5c6ef3841cb113dee8ed2d47fb7e1424de7e396cda3b5c80fe29e50581f29bfd86b3fc621145a5b4cb8317a1"
    "2e1ff62eec69b13cfdabbb3249801d504aa516742dabd6f1af2fda219b3db9ea10056a9d4c9913013502b91a"
    "a368cfe9792187c451e1f5c85052f1a1565ecfb3bc371d73074b132e5f53b8dbf9fd2966f910a8092310d2d1"
    "dc79a085f59931c504b2169470c03c18327f3927080ad77fa8535b7cc912b9c5c26e7c400a354fb6899ae3a9"
    "9876068cbeed51fce9ce9bee19107cbdec97a5d83b1fa2a799ce04450eb015fd44ef83c4e80c348b06ab7f3a"
    "437d474b2811ff46405087f82b3a63e5b6d2a371e8e3b982d55a8d74df8330688cd536d54b25ee917f60711d"
    "ca7ab59d903c0ed18643590a2898b136ffee415628029604b419fc55e00d8eab707dbc19f2ad5ed1539acb50"
    "27b73a13ddb984cfdf0c5a3de8e13d72068ed1022598361f7df27e9bd78ff7a232e5539d5587ca8b080b48bd"
    "b9b7b1bae2f1911a04d6ef3c3b784184ae8ef056b87f02ff1d2bcb4baaf21cc7fef1e03806ca96299df0dfbc"
    "56e1b2b43e4fc20c37f834c4af62127e7dae86c3c25a2f696ac8b589dec71d595bfbe94b5ed4bc07d800b330"
    "796fda89edb77be0294136139354eb8cd37591578f9c600dd9be8ec6219fdd507adf3397ed4d68707b8d13b2"
    "4ce4cd8fb22851bfe9d632407f31ed6f7cb1600d"
)
# SHA-256 of the ciphertext that SHAKE-256("kemeleon noise") decodes to. Never regenerate it.
NOISE = hashlib.shake_256(b"kemeleon noise").digest(kemeleon.ENCODED_SIZE)
NOISE_DECODED = "988834d5129da4e28d067d399afffc49148197b6f4fca6a90dea242dda69f2e7"
VALUE_SIZE = 1124
VALUE_BITS = 8986


class Draws:
    """Deterministic stand-ins for ``kemeleon._random_below``: SHA-256 of a label and a
    counter, as a big-endian integer modulo the bound. Stable forever, unlike numpy's
    distributions."""

    def __init__(self, label: bytes) -> None:
        self._label = label
        self._count = 0

    def __call__(self, bound: int) -> int:
        digest = hashlib.sha256(self._label + self._count.to_bytes(4, "big")).digest()
        self._count += 1

        return int.from_bytes(digest[:8], "big") % bound


class SeededDraws:
    """Fast seeded draws for the statistics: a buffer of numpy's uniform floats."""

    def __init__(self, seed: int, size: int = 4_000_000) -> None:
        self._floats = np.random.default_rng(seed).random(size).tolist()
        self._index = 0

    def __call__(self, bound: int) -> int:
        value = int(self._floats[self._index] * bound)
        self._index += 1

        return value


def _round(value: Fraction) -> int:
    """FIPS 203's rounding: to the nearest integer, a half up."""
    return int((value + Fraction(1, 2)) // 1)


def _packed(values: list[int], bits: int) -> bytes:
    """ByteEncode_d as FIPS 203 writes it: bit j of value i is bit d·i + j of the output."""
    stream = "".join(format(value, f"0{bits}b")[::-1] for value in values)

    return bytes(int(stream[i : i + 8][::-1], 2) for i in range(0, len(stream), 8))


def _reference_decode(data: bytes) -> bytes:
    """DecodeCtxtR as docs/format.md#post-quantum-frames describes it."""
    value = int.from_bytes(data[:VALUE_SIZE], "big") % (1 << VALUE_BITS)
    digits = [value // Q**index % Q for index in range(768)]
    c1 = [_round(Fraction(1024 * digit, Q)) % 1024 for digit in digits]

    return _packed(c1, 10) + data[VALUE_SIZE:]


def _synthetic_ciphertexts(count: int, seed: int) -> list[bytes]:
    """Ciphertexts of uniform values mod q, compressed as ML-KEM compresses them: what an
    MLWE ciphertext looks like, from seeded draws."""
    rng = np.random.default_rng(seed)
    u = rng.integers(0, Q, size=(count, 768))
    v = rng.integers(0, Q, size=(count, 256))
    c1 = ((u << 11) + Q) // (2 * Q) % 1024
    c2 = ((v << 5) + Q) // (2 * Q) % 16

    return [
        kemeleon._packed(row.tolist(), 10) + kemeleon._packed(nibbles.tolist(), 4)
        for row, nibbles in zip(c1, c2, strict=True)
    ]


def test_the_sizes_are_draft_02s() -> None:
    assert kemeleon.ENCODED_SIZE == 1252
    assert kemeleon.CIPHERTEXT_SIZE == 1088
    assert 2**VALUE_BITS < Q**768 < 2 ** (VALUE_BITS + 1)
    assert kemeleon._VALUE_BITS == VALUE_BITS
    assert kemeleon._VALUE_SIZE == VALUE_SIZE
    assert kemeleon._UNUSED_MASK == 0xFC
    assert kemeleon._ZERO_REJECTION == 209


@pytest.mark.parametrize("bits", [4, 10])
def test_compress_and_decompress_round_as_fips_203(bits: int) -> None:
    for x in range(Q):
        assert kemeleon._compress(x, bits) == _round(Fraction(2**bits * x, Q)) % 2**bits

    for y in range(2**bits):
        assert kemeleon._decompress(y, bits) == _round(Fraction(Q * y, 2**bits))


def test_the_packing_is_fips_203s() -> None:
    values = [(index * 389) % 1024 for index in range(768)]
    nibbles = [(index * 7) % 16 for index in range(256)]

    assert kemeleon._packed(values, 10) == _packed(values, 10)
    assert kemeleon._unpacked(_packed(values, 10), 10) == values
    assert kemeleon._unpacked(_packed(nibbles, 4), 4) == nibbles


def test_each_coefficient_gets_any_of_its_preimages(monkeypatch: pytest.MonkeyPatch) -> None:
    """SamplePreimage's three cases give exactly the values of Z_q that compress to each
    coefficient, wrapping around q at both ends."""
    for c in range(1024):
        preimages = {x for x in range(Q) if kemeleon._compress(x, 10) == c}
        drawn = set()

        for choice in range(4):
            monkeypatch.setattr(kemeleon, "_random_below", lambda bound, k=choice: k % bound)
            drawn.add(kemeleon._sample_preimage(c))

        assert drawn == preimages, c


def test_the_vector_is_frozen(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kemeleon, "_random_below", Draws(b"kemeleon vector 0"))

    assert kemeleon.encode_ciphertext(CIPHERTEXT) == bytes.fromhex(ENCODED)
    assert kemeleon.decode_ciphertext(bytes.fromhex(ENCODED)) == CIPHERTEXT
    assert _reference_decode(bytes.fromhex(ENCODED)) == CIPHERTEXT


def test_decoding_noise_is_frozen() -> None:
    decoded = kemeleon.decode_ciphertext(NOISE)

    assert hashlib.sha256(decoded).hexdigest() == NOISE_DECODED
    assert decoded == _reference_decode(NOISE)


def test_decoding_follows_the_documented_steps() -> None:
    rng = np.random.default_rng(4)

    for _ in range(5):
        data = rng.integers(0, 256, kemeleon.ENCODED_SIZE, dtype=np.uint8).tobytes()

        assert kemeleon.decode_ciphertext(data) == _reference_decode(data)


def test_real_ciphertexts_round_trip() -> None:
    """Through OpenSSL's ML-KEM: decoding gives back the exact ciphertext, so decapsulation
    gives the encapsulated secret."""
    key = MLKEM768PrivateKey.generate()
    public = key.public_key()
    encoded = 0

    while encoded < 200:
        secret, ciphertext = public.encapsulate()
        data = kemeleon.encode_ciphertext(ciphertext)

        if data is None:
            continue

        encoded += 1
        decoded = kemeleon.decode_ciphertext(data)

        assert len(data) == kemeleon.ENCODED_SIZE
        assert decoded == ciphertext
        assert key.decapsulate(decoded) == secret


def _ciphertext(c1: list[int], c2: list[int]) -> bytes:
    return kemeleon._packed(c1, 10) + kemeleon._packed(c2, 4)


def _draws(*, rejection: int) -> Callable[[int], int]:
    """The middle choice for every draw, ``rejection`` for the zero-coefficient draws."""
    return lambda bound: rejection if bound == kemeleon._ZERO_REJECTION else bound // 2


def test_a_value_past_b_bits_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """The draft's msb(r): bit 8986, the top bit a value below q^768 can have."""
    monkeypatch.setattr(kemeleon, "_random_below", _draws(rejection=1))

    assert kemeleon.encode_ciphertext(_ciphertext([1023] * 768, [1] * 256)) is None
    assert kemeleon.encode_ciphertext(_ciphertext([0] * 768, [1] * 256)) is not None


@pytest.mark.parametrize(("rejection", "is_encoded"), [(0, False), (1, True), (208, True)])
def test_a_zero_c2_coefficient_fails_one_time_in_209(
    monkeypatch: pytest.MonkeyPatch, rejection: int, *, is_encoded: bool
) -> None:
    bounds: list[int] = []
    draws = _draws(rejection=rejection)

    def recorded(bound: int) -> int:
        bounds.append(bound)

        return draws(bound)

    monkeypatch.setattr(kemeleon, "_random_below", recorded)
    c2 = [1] * 256
    c2[17] = 0
    encoded = kemeleon.encode_ciphertext(_ciphertext([0] * 768, c2))

    assert (encoded is not None) is is_encoded
    assert bounds.count(kemeleon._ZERO_REJECTION) == 1


def test_c2_is_stored_as_it_is(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kemeleon, "_random_below", _draws(rejection=1))
    c2 = [(index * 5) % 16 for index in range(256)]
    encoded = kemeleon.encode_ciphertext(_ciphertext([3] * 768, c2))

    assert encoded is not None
    assert encoded[VALUE_SIZE:] == kemeleon._packed(c2, 4)


def test_the_top_bits_are_drawn_and_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kemeleon, "_random_below", lambda bound: bound - 1)
    ciphertext = _ciphertext([0] * 768, [1] * 256)
    encoded = kemeleon.encode_ciphertext(ciphertext)

    assert encoded is not None
    assert encoded[0] & 0xFC == 0xFC

    for bit in range(2, 8):
        changed = bytes([encoded[0] ^ (1 << bit)]) + encoded[1:]

        assert kemeleon.decode_ciphertext(changed) == ciphertext


@pytest.mark.parametrize(
    "data",
    [bytes(1252), bytes([0xFF]) * 1252, NOISE, bytes(range(256)) * 4 + bytes(228)],
    ids=["zeros", "ones", "noise", "counting"],
)
def test_any_1252_bytes_decode_to_a_ciphertext(data: bytes) -> None:
    """A carrier holds whatever it holds there: ML-KEM's implicit rejection takes any
    ciphertext."""
    decoded = kemeleon.decode_ciphertext(data)

    assert len(decoded) == kemeleon.CIPHERTEXT_SIZE
    assert len(MLKEM768PrivateKey.generate().decapsulate(decoded)) == 32


def test_other_lengths_are_refused() -> None:
    for size in (0, 1087, 1089):
        with pytest.raises(ValueError, match="1088 bytes"):
            kemeleon.encode_ciphertext(bytes(size))

    for size in (0, 1251, 1253):
        with pytest.raises(ValueError, match="1252 bytes"):
            kemeleon.decode_ciphertext(bytes(size))


Encodings = tuple[int, list[bytes], list[bytes]]


@pytest.fixture(scope="module")
def encodings() -> Encodings:
    """Seeded synthetic ciphertexts through the encoder with seeded draws: the tries, the
    ciphertexts that encoded and their encodings, the same on every run."""
    ciphertexts = _synthetic_ciphertexts(1500, seed=8)
    patch = pytest.MonkeyPatch()
    patch.setattr(kemeleon, "_random_below", SeededDraws(seed=9))

    try:
        results = [
            (ciphertext, kemeleon.encode_ciphertext(ciphertext)) for ciphertext in ciphertexts
        ]
    finally:
        patch.undo()

    encoded = [(ciphertext, data) for ciphertext, data in results if data is not None]

    return len(ciphertexts), [pair[0] for pair in encoded], [pair[1] for pair in encoded]


def test_every_encoding_decodes_to_its_ciphertext(encodings: Encodings) -> None:
    _tries, ciphertexts, encoded = encodings

    for ciphertext, data in zip(ciphertexts, encoded, strict=True):
        assert kemeleon.decode_ciphertext(data) == ciphertext


def test_about_23_percent_of_ciphertexts_fail(encodings: Encodings) -> None:
    tries, _ciphertexts, encoded = encodings
    accepted = Fraction(2**VALUE_BITS, Q**768) * (1 - Fraction(1, Q)) ** 256
    failures = 1 - len(encoded) / tries

    assert float(1 - accepted) == pytest.approx(0.2324, abs=1e-4)
    assert failures == pytest.approx(float(1 - accepted), abs=0.04)  # 3.7 standard deviations


def test_every_bit_of_the_output_is_balanced(encodings: Encodings) -> None:
    """The top 6 bits included: the encoder fills them, so the 1124-byte value looks like any
    other 1124 random bytes."""
    _tries, _ciphertexts, encoded = encodings
    stored = np.frombuffer(b"".join(encoded), dtype=np.uint8).reshape(len(encoded), -1)
    shares = np.unpackbits(stored, axis=1).mean(axis=0)
    tolerance = 5 * np.sqrt(0.25 / len(encoded))

    assert np.abs(shares - 0.5).max() < tolerance
    assert np.abs(shares[:6] - 0.5).max() < tolerance


def test_c2_coefficients_are_uniform(encodings: Encodings) -> None:
    _tries, _ciphertexts, encoded = encodings
    nibbles = [n for data in encoded for n in kemeleon._unpacked(data[VALUE_SIZE:], 4)]
    counts = np.bincount(nibbles, minlength=16)
    expected = len(nibbles) / 16

    assert ((counts - expected) ** 2 / expected).sum() < 45  # chi-square, 15 degrees: p < 1e-4


def test_the_digits_are_uniform_preimages(encodings: Encodings) -> None:
    """Without the preimages the digits would all be decompressed values, 1024 of the 3329."""
    _tries, _ciphertexts, encoded = encodings
    decompressed = {kemeleon._decompress(c, 10) for c in range(1024)}
    digits = []

    for data in encoded[:50]:
        value = int.from_bytes(data[:VALUE_SIZE], "big") % (1 << VALUE_BITS)
        digits += [value // Q**index % Q for index in range(0, 768, 8)]

    share = sum(digit in decompressed for digit in digits) / len(digits)

    assert share == pytest.approx(1024 / Q, abs=0.03)
