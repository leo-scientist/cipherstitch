"""Bech32m, the text form of public keys."""

import hashlib

import pytest

from cipherstitch.recipients import bech32
from cipherstitch.recipients.bech32 import Bech32Error, ChecksumError

# BIP-350's test vectors for Bech32m.
VALID = [
    "A1LQFN3A",
    "a1lqfn3a",
    "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
    "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
    "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
    "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
    "?1v759aa",
]
INVALID = [
    chr(0x20) + "1xj0phk",  # HRP character out of range
    chr(0x7F) + "1g6xzxy",
    chr(0x80) + "1vctc34",
    "qyrz8wqd2c9m",  # no separator
    "1qyrz8wqd2c9m",  # empty HRP
    "y1b0jsk6g",  # invalid data character
    "lt1igcx5c0",
    "in1muywd",  # too short checksum
    "mm1crxm3i",  # invalid character in checksum
    "au1s5cgom",
    "M1VUXWEZ",  # checksum calculated with the uppercase HRP
    "16plkw9",  # empty HRP
    "1p2gdwpf",
]
# BIP-350 refuses it for its length alone, which public keys need to exceed.
TOO_LONG_FOR_BIP_350 = (
    "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4"
)


@pytest.mark.parametrize("text", VALID)
def test_valid_vectors_decode(text: str) -> None:
    prefix, _words = bech32.decode_words(text)

    assert prefix == text[: text.rfind("1")].lower()


@pytest.mark.parametrize("text", INVALID)
def test_invalid_vectors_are_refused(text: str) -> None:
    with pytest.raises(Bech32Error):
        bech32.decode_words(text)


def test_there_is_no_length_limit() -> None:
    assert bech32.decode_words(TOO_LONG_FOR_BIP_350)[0].startswith("an84")


@pytest.mark.parametrize("size", [0, 1, 2, 32, 33, 1249])
def test_bytes_round_trip(size: int) -> None:
    data = hashlib.shake_256(b"bech32").digest(size)
    text = bech32.encode("ciphst", data)

    assert text.startswith("ciphst1")
    assert text == text.lower()
    assert bech32.decode(text) == ("ciphst", data)


def test_uppercase_reads_but_mixed_case_does_not() -> None:
    text = bech32.encode("ciphst", bytes(range(32)))

    assert bech32.decode(text.upper()) == ("ciphst", bytes(range(32)))

    with pytest.raises(Bech32Error, match="Mixed case"):
        bech32.decode(text[:10] + text[10:].upper())


def test_any_changed_character_breaks_the_checksum() -> None:
    text = bech32.encode("ciphstpq", hashlib.shake_256(b"key").digest(1249))
    start = len("ciphstpq1")

    for position in range(start, len(text), 97):
        replacement = "q" if text[position] != "q" else "p"
        changed = text[:position] + replacement + text[position + 1 :]

        with pytest.raises(ChecksumError):
            bech32.decode(changed)


def test_a_dropped_character_breaks_the_checksum() -> None:
    text = bech32.encode("ciphst", bytes(range(32)))

    with pytest.raises(Bech32Error):
        bech32.decode(text[:20] + text[21:])


def words_text(words: list[int]) -> str:
    checksum = bech32._checksum("ciphst", words)

    return "ciphst1" + "".join(bech32.CHARSET[w] for w in [*words, *checksum])


def test_padding_bits_must_be_zero() -> None:
    """10 bits are one byte and 2 bits of padding, which must be clear: otherwise several
    texts would stand for the same key."""
    assert bech32.decode(words_text([0, 0])) == ("ciphst", bytes(1))

    with pytest.raises(Bech32Error, match="padding"):
        bech32.decode(words_text([0, 1]))


def test_padding_must_be_shorter_than_a_group() -> None:
    """15 bits are one byte and 7 bits of padding: a whole 5-bit group too many."""
    assert bech32.decode_words(words_text([0, 0, 0])) == ("ciphst", [0, 0, 0])

    with pytest.raises(Bech32Error, match="padding"):
        bech32.decode(words_text([0, 0, 0]))
