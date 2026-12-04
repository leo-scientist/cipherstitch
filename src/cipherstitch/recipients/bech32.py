"""Bech32m (BIP-350), the text form of public keys (docs/format.md#recipient-keys), without
BIP-173's 90-character limit: a post-quantum key is about 2000 characters. Lowercase letters and
digits only, so a double click selects all of it and chats don't break it.

The checksum catches any single changed character at any length, and up to 4 of them within
89 characters. Its code repeats every 1023 characters, so in a longer text two equal changes
that far apart cancel out: key payloads carry a hash of their own as well."""

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
SEPARATOR = "1"
_BECH32M_CONSTANT = 0x2BC830A3
_GENERATOR = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
_CHECKSUM_SIZE = 6
_LOWEST_HRP_CHARACTER = 33
_HIGHEST_HRP_CHARACTER = 126
_VALUES = {character: value for value, character in enumerate(CHARSET)}


class Bech32Error(ValueError):
    """Not a Bech32m string."""


class ChecksumError(Bech32Error):
    """A Bech32m string whose checksum doesn't match: a typo or a damaged copy."""


def encode(prefix: str, data: bytes) -> str:
    """``prefix`` (lowercase), the separator, ``data`` in 5-bit groups and the checksum."""
    words = _regrouped(data, 8, 5, is_padded=True)
    checksum = _checksum(prefix, words)

    return prefix + SEPARATOR + "".join(CHARSET[word] for word in words + checksum)


def decode(text: str) -> tuple[str, bytes]:
    """The prefix and the data of ``text``."""
    prefix, words = decode_words(text)

    return prefix, bytes(_regrouped(words, 5, 8, is_padded=False))


def decode_words(text: str) -> tuple[str, list[int]]:
    """The prefix and the 5-bit groups of ``text``, checksum checked and dropped."""
    if any(ord(c) < _LOWEST_HRP_CHARACTER or ord(c) > _HIGHEST_HRP_CHARACTER for c in text):
        raise Bech32Error("Character out of range")

    if text.lower() != text and text.upper() != text:
        raise Bech32Error("Mixed case")

    text = text.lower()
    separator = text.rfind(SEPARATOR)

    if separator < 1:
        raise Bech32Error("No prefix")

    if len(text) - separator - 1 < _CHECKSUM_SIZE:
        raise Bech32Error("Too short")

    prefix, rest = text[:separator], text[separator + 1 :]

    if any(c not in _VALUES for c in rest):
        raise Bech32Error("Invalid character")

    words = [_VALUES[c] for c in rest]

    if _polymod(_expanded(prefix) + words) != _BECH32M_CONSTANT:
        raise ChecksumError("The checksum doesn't match")

    return prefix, words[:-_CHECKSUM_SIZE]


def _checksum(prefix: str, words: list[int]) -> list[int]:
    value = _polymod([*_expanded(prefix), *words, *[0] * _CHECKSUM_SIZE]) ^ _BECH32M_CONSTANT

    return [(value >> 5 * (_CHECKSUM_SIZE - 1 - i)) & 31 for i in range(_CHECKSUM_SIZE)]


def _polymod(values: list[int]) -> int:
    checksum = 1

    for value in values:
        top = checksum >> 25
        checksum = (checksum & 0x1FFFFFF) << 5 ^ value

        for i, generator in enumerate(_GENERATOR):
            if (top >> i) & 1:
                checksum ^= generator

    return checksum


def _expanded(prefix: str) -> list[int]:
    return [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix]


def _regrouped(
    values: bytes | list[int], from_bits: int, to_bits: int, *, is_padded: bool
) -> list[int]:
    """``values`` of ``from_bits`` bits as groups of ``to_bits`` bits (BIP-173's convertbits).
    Unpadded, leftover bits must be fewer than ``from_bits`` and zero."""
    accumulator = bits = 0
    mask = (1 << to_bits) - 1
    kept = (1 << (from_bits + to_bits - 1)) - 1  # the bits a group can still need
    result = []

    for value in values:
        accumulator = ((accumulator << from_bits) | value) & kept
        bits += from_bits

        while bits >= to_bits:
            bits -= to_bits
            result.append((accumulator >> bits) & mask)

    if is_padded and bits:
        result.append((accumulator << (to_bits - bits)) & mask)
    elif not is_padded and (bits >= from_bits or (accumulator << (to_bits - bits)) & mask):
        raise Bech32Error("Invalid padding")

    return result
