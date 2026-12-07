"""The service's key functions for the front ends: reading and checking a recipient's public
key, making and unlocking private keys, and saving public keys."""

from pathlib import Path

import pytest

from cipherstitch import service, standard
from cipherstitch.errors import (
    CipherStitchError,
    DamagedPublicKeyError,
    InvalidPublicKeyError,
    NotAvailableError,
    UnlockError,
    WeakPasswordError,
)
from cipherstitch.params.settings import Settings
from cipherstitch.password import password_strength
from cipherstitch.recipients import keys
from cipherstitch.recipients.keys import Kind, PrivateKey

VERY_STRONG = "Correct-Horse-42!"  # very strong, as Standard mode asks
STRONG = "harbour lanterns"  # strong: Research's default minimum, not Standard's
KEY = PrivateKey(Kind.CLASSICAL, bytes(range(32))).public_key()


def test_a_public_key_reads_from_its_text_or_its_file(tmp_path: Path) -> None:
    """Text is a ``str``, a .cspub file a ``Path``: a path given as a string is text."""
    path = tmp_path / "anna.cspub"
    service.save_public_key(path, KEY)

    assert service.read_public_key(f"  {KEY.text}\n") == KEY
    assert service.read_public_key(path) == KEY
    assert service.check_recipient(KEY.text) is None
    assert service.check_recipient(path) is None

    with pytest.raises(InvalidPublicKeyError, match=f"^{keys.NOT_A_KEY}$"):
        service.read_public_key(str(path))


def test_the_api_and_the_cli_read_a_recipient_by_its_text(tmp_path: Path) -> None:
    """Text that starts as key text does is a key, damaged or not. Any other text is a path,
    and a Path always is."""
    path = tmp_path / "anna.cspub"
    service.save_public_key(path, KEY)
    damaged = f"\n  {KEY.text[:-3]}"

    for value in (KEY.text, f"  {KEY.text.upper()}\n", str(path), path):
        assert service.read_recipient(value) == KEY

    with pytest.raises(DamagedPublicKeyError, match=f"^{keys.DAMAGED}$"):
        service.read_recipient(damaged)

    with pytest.raises(FileNotFoundError):
        service.read_recipient("anna.cspub")

    with pytest.raises(FileNotFoundError):
        service.read_recipient(Path(KEY.text))


def test_check_recipient_says_why_a_key_cant_be_used(tmp_path: Path) -> None:
    damaged = KEY.text[:-1] + ("q" if KEY.text[-1] != "q" else "p")
    other = tmp_path / "other.cspub"
    other.write_text("hello", encoding="utf-8")

    with pytest.raises(DamagedPublicKeyError, match=f"^{keys.DAMAGED}$"):
        service.check_recipient(damaged)

    with pytest.raises(InvalidPublicKeyError, match=r"^other\.cspub isn't a CipherStitch public"):
        service.check_recipient(other)

    with pytest.raises(FileNotFoundError):
        service.check_recipient(tmp_path / "missing.cspub")


def test_a_new_private_key_unlocks_to_the_same_key(tmp_path: Path) -> None:
    path = tmp_path / "me.cskey"
    created = service.new_private_key(path, VERY_STRONG)

    assert created.kind is service.KeyKind.CLASSICAL
    assert service.unlock_private_key(path, VERY_STRONG) == created

    with pytest.raises(UnlockError, match=r"^Couldn't unlock me\.cskey\."):
        service.unlock_private_key(path, STRONG)

    with pytest.raises(CipherStitchError, match=r"^me\.cskey already exists$"):
        service.new_private_key(path, VERY_STRONG)


def test_a_file_that_cant_be_a_private_key_is_refused_before_its_passphrase(
    tmp_path: Path,
) -> None:
    """A file of another size never unlocks, so it is named at once: a photo or a .cspub
    chosen by mistake. One of the right size may be a key until a passphrase says otherwise."""
    path = tmp_path / "me.cskey"
    service.new_private_key(path, VERY_STRONG)
    public = tmp_path / "anna.cspub"
    service.save_public_key(public, KEY)
    random_bytes = tmp_path / "random.cskey"
    random_bytes.write_bytes(bytes(keys.FILE_SIZE))
    longer = tmp_path / "longer.cskey"
    longer.write_bytes(path.read_bytes() + b"\0")

    assert service.check_private_key(path) is None
    assert service.check_private_key(random_bytes) is None

    for refused in (public, longer):
        with pytest.raises(CipherStitchError, match=f"^{refused.name} isn't a CipherStitch pri"):
            service.check_private_key(refused)

    folder = tmp_path / "keys"
    folder.mkdir()

    with pytest.raises(CipherStitchError, match=r"^Private key keys is a folder, not a file$"):
        service.check_private_key(folder)

    with pytest.raises(FileNotFoundError):
        service.check_private_key(tmp_path / "missing.cskey")


def test_standard_mode_needs_a_very_strong_passphrase(tmp_path: Path) -> None:
    """Checked as a password is when hiding, before anything is written."""
    path = tmp_path / "me.cskey"
    message = standard.weak_password(
        standard.MIN_PASSWORD_STRENGTH, is_research=False, what="passphrase"
    )

    assert password_strength(STRONG) < standard.MIN_PASSWORD_STRENGTH
    assert message.startswith("Standard mode needs a very strong passphrase. Try ")

    with pytest.raises(WeakPasswordError, match=f"^{message}$"):
        service.new_private_key(path, STRONG)

    assert not path.exists()


def test_only_research_mode_makes_post_quantum_keys(tmp_path: Path) -> None:
    path = tmp_path / "me.cskey"

    with pytest.raises(NotAvailableError, match=f"^{standard.POST_QUANTUM_OFF}$"):
        service.new_private_key(path, VERY_STRONG, kind=Kind.POST_QUANTUM)

    assert not path.exists()
    assert standard.POST_QUANTUM_OFF == (
        "Off in Standard mode: post-quantum encryption is in Research mode"
    )

    created = service.new_private_key(path, STRONG, is_research=True, kind=Kind.POST_QUANTUM)

    assert created.kind is Kind.POST_QUANTUM
    assert service.unlock_private_key(path, STRONG) == created
    assert service.new_private_key(tmp_path / "classic.cskey", VERY_STRONG).kind is Kind.CLASSICAL


def test_research_mode_takes_the_minimum_its_settings_set(tmp_path: Path) -> None:
    service.new_private_key(tmp_path / "strong.cskey", STRONG, is_research=True)
    weak = Settings.of({"crypto.minpw": 0})
    service.new_private_key(tmp_path / "weak.cskey", "abc", is_research=True, settings=weak)

    with pytest.raises(WeakPasswordError, match=r"^The Research parameters need a strong passph"):
        service.new_private_key(tmp_path / "weak-2.cskey", "abc", is_research=True)


@pytest.mark.parametrize("is_research", [False, True], ids=["standard", "research"])
def test_a_private_key_always_needs_a_passphrase(tmp_path: Path, is_research: bool) -> None:
    path = tmp_path / "me.cskey"
    no_minimum = Settings.of({"crypto.minpw": 0})

    with pytest.raises(CipherStitchError, match=r"^A private key needs a passphrase$"):
        service.new_private_key(path, "", is_research=is_research, settings=no_minimum)

    assert not path.exists()


def test_the_password_wording_is_unchanged() -> None:
    assert standard.weak_password(3, is_research=True) == (
        "The Research parameters need a strong password. Try a few uncommon words or a longer "
        "random string"
    )
