import hashlib
import math
import secrets
from pathlib import Path

import pytest
from zxcvbn import zxcvbn

from cipherstitch import passphrase
from cipherstitch.password import STRENGTH_LABELS, password_strength

# EFF's Long Wordlist as EFF publishes it (src/cipherstitch/resources/LICENSE-eff-wordlist.txt).
WORD_LIST_SHA256 = "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e"
LIST_SIZE = 7776


def test_the_word_list_is_effs_unmodified() -> None:
    word_list = Path(passphrase.__file__).parent / "resources" / "eff_large_wordlist.txt"

    assert hashlib.sha256(word_list.read_bytes()).hexdigest() == WORD_LIST_SHA256


def test_the_words_are_distinct_lowercase_letters_and_hyphens() -> None:
    words = passphrase.words()
    letters = [word.replace("-", "") for word in words]  # drop-down, felt-tip, t-shirt, yo-yo

    assert len(set(words)) == len(words) == LIST_SIZE
    assert all(word.isascii() and word.isalpha() and word.islower() for word in letters)


def test_a_passphrase_holds_over_77_bits() -> None:
    assert passphrase.WORD_COUNT * math.log2(len(passphrase.words())) > 77


def test_a_passphrase_is_words_drawn_by_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    drawn = iter(range(passphrase.WORD_COUNT))
    monkeypatch.setattr(secrets, "choice", lambda words: words[next(drawn)])

    assert passphrase.generate() == " ".join(passphrase.words()[: passphrase.WORD_COUNT])


def test_each_passphrase_is_new_and_made_of_list_words() -> None:
    first, second = passphrase.generate(), passphrase.generate()

    assert first != second
    assert len(first.split(" ")) == passphrase.WORD_COUNT
    assert set(first.split(" ")) <= set(passphrase.words())


def test_the_words_zxcvbn_guesses_first_still_rate_very_strong() -> None:
    cheapest = sorted(passphrase.words(), key=lambda word: zxcvbn(word)["guesses"])

    phrase = " ".join(cheapest[: passphrase.WORD_COUNT])

    assert STRENGTH_LABELS[password_strength(phrase)] == "Very strong"
