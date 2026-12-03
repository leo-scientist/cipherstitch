"""Random passphrases from EFF's Long Wordlist (docs/security.md#choosing-a-password)."""

import secrets
from functools import cache
from pathlib import Path

WORD_COUNT = 6  # 6 × log2(7776) ≈ 77.5 bits
_WORD_LIST = Path(__file__).parent / "resources" / "eff_large_wordlist.txt"


@cache
def words() -> tuple[str, ...]:
    """The list's 7776 words. Each line is five dice digits, a tab and the word."""
    lines = _WORD_LIST.read_text(encoding="ascii").splitlines()

    return tuple(line.partition("\t")[2] for line in lines)


def generate() -> str:
    """:data:`WORD_COUNT` words drawn independently, joined by single spaces."""
    vocabulary = words()

    return " ".join(secrets.choice(vocabulary) for _ in range(WORD_COUNT))
