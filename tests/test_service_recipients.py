"""Hiding for a public key and revealing with its private key through the service: the
refusals (D11), Standard's rules, the space a recipient frame takes, the steps and the flat
cover advice."""

from dataclasses import replace
from pathlib import Path
from typing import Any, NoReturn

import numpy as np
import pytest
from PIL import Image

from cipherstitch import (
    ciphers,
    container,
    methods,
    payload,
    risks,
    service,
    service_keys,
    service_space,
    standard,
)
from cipherstitch.catalog import CipherId, MethodId, MethodKey
from cipherstitch.errors import (
    CapacityError,
    NoHiddenDataError,
    NotAvailableError,
    OperationCancelledError,
    UnlockError,
)
from cipherstitch.methods import Tuning, lsb, trellis
from cipherstitch.methods.lsb import ImageChannel
from cipherstitch.params.settings import Settings
from cipherstitch.payload import HiddenFile
from cipherstitch.recipients import frame, keys
from cipherstitch.recipients.keys import Kind, PrivateKey
from cipherstitch.service import HideOptions, KeyExchange, PrivateKeyFile, ResearchReveal

from .conftest import ImageFactory

STRONG = "Correct-Horse-42!"
KEY = PrivateKey(Kind.CLASSICAL, bytes(range(32)))
OTHER_KEY = PrivateKey(Kind.CLASSICAL, bytes(range(1, 33)))
FILE = HiddenFile("letter.txt", b"for your eyes only " * 4)  # under the advised 220 B
TEXT = "Every word here can carry two bits. " * 400
FOR_KEY = HideOptions(method=MethodId.LSB, recipient=KEY.public_key())
WITH_PASSWORD = HideOptions(method=MethodId.LSB, password=STRONG)


@pytest.fixture
def key_file(tmp_path: Path) -> PrivateKeyFile:
    path = tmp_path / "me.cskey"
    created = service.new_private_key(path, STRONG)

    assert created == service.unlock_private_key(path, STRONG)

    return PrivateKeyFile(path, STRONG)


def _hidden_for_key(cover: Path, tmp_path: Path, options: HideOptions = FOR_KEY) -> Path:
    output = tmp_path / f"for-key{cover.suffix}"
    service.hide(cover, FILE, output, options)

    return output


def test_standard_mode_hides_for_a_public_key_and_reveals_with_the_private_key(
    make_image: ImageFactory, tmp_path: Path, key_file: PrivateKeyFile
) -> None:
    """No password is needed or checked. The key opens it unlocked or from its file."""
    unlocked = service.unlock_private_key(key_file.path, key_file.passphrase)
    options = replace(FOR_KEY, recipient=unlocked.public_key())
    output = _hidden_for_key(make_image(), tmp_path, options)
    private_keys: tuple[PrivateKey | PrivateKeyFile, ...] = (unlocked, key_file)

    for index, private_key in enumerate(private_keys):
        result = service.reveal(output, tmp_path / f"out-{index}", private_key=private_key)

        assert result.path.read_bytes() == FILE.data
        assert (result.method, result.cipher) == (MethodId.LSB, FOR_KEY.cipher)
        assert result.key_exchange is KeyExchange.CLASSICAL
        assert result.is_integrity_verified


def test_a_recipient_frame_needs_the_right_key(make_image: ImageFactory, tmp_path: Path) -> None:
    """Another key, a password or nothing finds what a clean carrier gives: nothing."""
    output = _hidden_for_key(make_image(), tmp_path)

    with pytest.raises(NoHiddenDataError, match=f"^{payload.KEY_NOT_FOUND_MESSAGE}"):
        service.reveal(output, tmp_path / "out", private_key=OTHER_KEY)

    for password in (STRONG, None):
        with pytest.raises(NoHiddenDataError, match=f"^{payload.NOT_FOUND_MESSAGE}"):
            service.reveal(output, tmp_path / "out", password)


@pytest.mark.parametrize(
    ("password", "private_key", "message"),
    [
        (None, KEY, payload.KEY_NOT_FOUND_MESSAGE),
        (STRONG, None, payload.NOT_FOUND_MESSAGE),
        (STRONG, KEY, payload.NOT_FOUND_MESSAGE),
    ],
    ids=["key", "password", "both"],
)
def test_nothing_found_speaks_of_a_key_only_when_a_key_alone_was_tried(
    make_image: ImageFactory,
    tmp_path: Path,
    password: str | None,
    private_key: PrivateKey | None,
    message: str,
) -> None:
    """A reveal with a password as well keeps the password's wording: the password may be
    the wrong one. Either way the front ends' hints follow (``payload.is_not_found``)."""
    with pytest.raises(NoHiddenDataError) as raised:
        service.reveal(make_image(), tmp_path / "out", password, private_key=private_key)

    assert str(raised.value).startswith(message)
    assert payload.is_not_found(raised.value)
    assert not (tmp_path / "out").exists()


def test_is_not_found_tells_nothing_found_from_a_damaged_payload() -> None:
    for message in (payload.NOT_FOUND_MESSAGE, payload.KEY_NOT_FOUND_MESSAGE):
        assert payload.is_not_found(NoHiddenDataError(message, "Install the extra"))

    assert not payload.is_not_found(NoHiddenDataError("Hidden data is truncated"))


def test_a_key_only_reveal_keeps_the_hints_of_skipped_channels(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def skipped(
        path: Path, tuning: Tuning, method: MethodKey | None
    ) -> tuple[list[container.Group], tuple[str, ...]]:
        groups, _missing = open_groups(path, tuning, method)

        return groups, ("FLAC needs the audio extra",)

    open_groups = service._open_groups
    monkeypatch.setattr(service, "_open_groups", skipped)
    monkeypatch.setattr(ciphers, "missing_hint", lambda: None)  # a core-only install's
    cover = tmp_path / "cover.txt"
    cover.write_text(TEXT, encoding="utf-8")
    expected = f"{payload.KEY_NOT_FOUND_MESSAGE}. FLAC needs the audio extra"

    with pytest.raises(NoHiddenDataError, match=f"^{expected}$"):
        service.reveal(cover, tmp_path / "out", private_key=KEY)


def test_a_password_and_a_private_key_together_open_either_frame(
    make_image: ImageFactory, tmp_path: Path
) -> None:
    for_key = _hidden_for_key(make_image(), tmp_path)
    with_password = tmp_path / "with-password.png"
    service.hide(make_image(), FILE, with_password, WITH_PASSWORD)

    for index, (output, exchange) in enumerate(
        ((for_key, KeyExchange.CLASSICAL), (with_password, None))
    ):
        result = service.reveal(output, tmp_path / f"out-{index}", STRONG, private_key=KEY)

        assert result.path.read_bytes() == FILE.data
        assert result.key_exchange is exchange


def test_a_password_reveal_does_no_key_work(
    make_image: ImageFactory, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refused(*_args: object) -> None:
        raise AssertionError("a password reveal did key work")

    output = tmp_path / "out.png"
    service.hide(make_image(), FILE, output, WITH_PASSWORD)
    monkeypatch.setattr(keys, "unlock", refused)
    monkeypatch.setattr(frame, "from_prefix", refused)

    assert service.reveal(output, tmp_path / "out", STRONG).key_exchange is None


@pytest.mark.parametrize(
    ("options", "message"),
    [
        (replace(FOR_KEY, password=STRONG), container.NOT_BOTH_KEYS),
        (replace(FOR_KEY, keyfile=Path("key.bin")), container.RECIPIENT_TAKES_NO_KEYFILE),
        (
            replace(FOR_KEY, cipher=CipherId.NONE, is_research=True),
            container.RECIPIENT_NEEDS_A_CIPHER,
        ),
    ],
    ids=["password", "keyfile", "no cipher"],
)
def test_a_public_key_takes_no_password_no_keyfile_and_always_encrypts(
    make_image: ImageFactory, tmp_path: Path, options: HideOptions, message: str
) -> None:
    """Refused before any work, even before the keyfile is read (D11)."""
    cover, output = make_image(), tmp_path / "out.png"
    steps: list[str] = []

    assert service.unavailable_reason(options, cover) == message

    with pytest.raises(NotAvailableError, match=f"^{message}$"):
        service.hide(cover, FILE, output, options, lambda *step: steps.append(step[2]))

    assert steps == []
    assert not output.exists()


def test_hide_options_check_the_recipient(make_image: ImageFactory, tmp_path: Path) -> None:
    cover, output = make_image(), tmp_path / "out.png"
    recipient = KEY.public_key()
    options = service.hide_options(cover, output, CipherId.AES_GCM, recipient=recipient)

    assert (options.recipient, options.key_exchange) == (recipient, KeyExchange.CLASSICAL)

    with pytest.raises(NotAvailableError, match=f"^{container.RECIPIENT_NEEDS_A_CIPHER}$"):
        service.hide_options(cover, output, CipherId.NONE, is_research=True, recipient=recipient)


def test_standard_rules_apply_to_a_recipient_hide(make_image: ImageFactory, tmp_path: Path) -> None:
    cover = make_image()
    fernet = replace(FOR_KEY, cipher=CipherId.FERNET)

    assert service.unavailable_reason(fernet, cover) == standard.cipher_reason(CipherId.FERNET)

    grey = make_image("grey.png", mode="L")

    assert (service.unavailable_reason(FOR_KEY, grey) or "").startswith(standard.OFF)


def test_research_mode_hides_for_a_public_key_in_every_order(
    make_image: ImageFactory, tmp_path: Path
) -> None:
    cover = make_image()

    for order in container.UnitOrder:
        settings = Settings.of({"frame.order": order.value})
        options = replace(FOR_KEY, is_research=True, settings=settings)
        output = tmp_path / f"{order}.png"
        service.hide(cover, FILE, output, options)
        research = ResearchReveal(MethodId.LSB, CipherId.AES_GCM, settings)
        result = service.reveal(output, tmp_path / str(order), research=research, private_key=KEY)

        assert result.path.read_bytes() == FILE.data
        assert result.key_exchange is KeyExchange.CLASSICAL


def test_research_mode_reveals_no_plain_frame_with_a_private_key(
    make_image: ImageFactory, tmp_path: Path, key_file: PrivateKeyFile
) -> None:
    research = ResearchReveal(MethodId.LSB, CipherId.NONE)

    for private_key in (KEY, key_file):
        with pytest.raises(NotAvailableError, match=r"^Revealing with a private key needs"):
            service.reveal(
                make_image(), tmp_path / "out", research=research, private_key=private_key
            )


def _recorder(steps: list[tuple[int, int, str]]) -> service.ProgressCallback:
    def record(index: int, count: int, label: str) -> None:
        steps.append((index, count, label))

    return record


def test_unlocking_is_the_first_step_and_a_wrong_passphrase_stops_there(
    make_image: ImageFactory, tmp_path: Path, key_file: PrivateKeyFile
) -> None:
    unlocked = service.unlock_private_key(key_file.path, key_file.passphrase)
    output = _hidden_for_key(
        make_image(), tmp_path, replace(FOR_KEY, recipient=unlocked.public_key())
    )
    steps: list[tuple[int, int, str]] = []
    expected = ("Unlocking the private key", "Trying every method", "Decrypting and verifying")

    assert service.reveal_step_labels(None, None, key_file) == expected
    assert service.reveal_step_labels(None, None, KEY) == expected[1:]

    service.reveal(output, tmp_path / "out", on_progress=_recorder(steps), private_key=key_file)

    assert [label for _index, _count, label in steps] == [*expected, expected[-1]]
    assert {count for _index, count, _label in steps} == {3}

    steps.clear()
    wrong = PrivateKeyFile(key_file.path, f"not {STRONG}")

    with pytest.raises(UnlockError, match=r"^Couldn't unlock me\.cskey\. The passphrase is wrong"):
        service.reveal(output, tmp_path / "wrong", on_progress=_recorder(steps), private_key=wrong)

    assert [label for _index, _count, label in steps] == [expected[0]]
    assert not (tmp_path / "wrong").exists()


def test_cancelling_at_the_unlock_step_unlocks_nothing(
    make_image: ImageFactory, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unlock(*_args: object) -> NoReturn:
        raise AssertionError("unlocked after the cancel")

    def cancel(index: int, _count: int, _label: str) -> None:
        if index == 0:
            raise OperationCancelledError

    monkeypatch.setattr(keys, "unlock", unlock)
    key_file = PrivateKeyFile(tmp_path / "me.cskey", STRONG)

    with pytest.raises(OperationCancelledError):
        service.reveal(make_image(), tmp_path / "out", on_progress=cancel, private_key=key_file)

    assert not (tmp_path / "out").exists()


def test_reveal_steps_with_a_password_and_a_key_file(key_file: PrivateKeyFile) -> None:
    research = ResearchReveal(MethodId.LSB, CipherId.AES_GCM)

    assert service.reveal_step_labels(STRONG, research, key_file) == (
        "Unlocking the private key",
        "Extracting · LSB",
        "Deriving key · Argon2id",
        "Decrypting · AES-256-GCM",
    )


def test_hiding_for_a_key_names_its_fingerprint_and_derives_no_key(
    make_image: ImageFactory, tmp_path: Path
) -> None:
    fingerprint = KEY.public_key().fingerprint
    short = service.short_fingerprint(KEY.public_key())
    labels = service.hide_step_labels(FOR_KEY, tmp_path / "out.png")
    steps: list[str] = []

    assert short == f"{fingerprint[:9]}…"
    assert labels == (f"Encrypting for {short} · AES-256-GCM", "Embedding · LSB", "Writing PNG")

    service.hide(make_image(), FILE, tmp_path / "out.png", FOR_KEY, lambda *s: steps.append(s[2]))

    assert steps == [*labels, labels[-1]]


@pytest.mark.parametrize(
    ("name", "method"),
    [("cover.png", MethodId.LSB), ("cover.txt", MethodId.ZERO_WIDTH)],
)
def test_a_recipient_frame_takes_16_bytes_more(
    make_image: ImageFactory, tmp_path: Path, name: str, method: MethodId
) -> None:
    """On trellis channels too, whose lead holds the 16 extra bytes outside the capacity."""
    cover = make_image() if name.endswith(".png") else tmp_path / name

    if name.endswith(".txt"):
        cover.write_text(TEXT, encoding="utf-8")

    with_password = HideOptions(method=method, password=STRONG, is_research=True)
    for_key = replace(with_password, password=None, recipient=KEY.public_key())
    password_estimate = service.estimate(cover, FILE.name, len(FILE.data), with_password)
    key_estimate = service.estimate(cover, FILE.name, len(FILE.data), for_key)

    assert key_estimate.required == password_estimate.required + container.RECIPIENT_EXTRA_SIZE
    assert key_estimate.available == password_estimate.available


def test_an_estimate_counts_a_key_exchange_before_the_key_is_chosen(
    make_image: ImageFactory,
) -> None:
    """A front end with the key card chosen and no key yet counts the recipient frame; every
    other estimate stays as it was."""
    cover = make_image()
    size = len(FILE.data)
    password = service.estimate(cover, FILE.name, size, WITH_PASSWORD)
    for_key = service.estimate(cover, FILE.name, size, FOR_KEY)
    no_key_yet = replace(WITH_PASSWORD, password=None)
    counted = service.estimate(
        cover, FILE.name, size, no_key_yet, key_exchange=KeyExchange.CLASSICAL
    )

    assert counted == for_key
    assert service.estimate(cover, FILE.name, size, no_key_yet) == password
    assert service.estimate(cover, FILE.name, size, FOR_KEY, key_exchange=None) == for_key


def test_standard_limit_counts_the_recipient_frame(
    make_image: ImageFactory, tmp_path: Path
) -> None:
    """A payload at the advised size with a password is 16 bytes over it for a public key."""
    cover = make_image(size=(160, 120))
    empty = service.estimate(cover, FILE.name, 0, WITH_PASSWORD)

    assert empty.limit is not None

    hidden = HiddenFile(FILE.name, bytes(empty.limit - empty.required))
    service.hide(cover, hidden, tmp_path / "with-password.png", WITH_PASSWORD)
    estimate = service.estimate(cover, hidden.name, len(hidden.data), FOR_KEY)

    assert estimate.excess == container.RECIPIENT_EXTRA_SIZE

    with pytest.raises(CapacityError, match=f"^{standard.over_limit('16 bytes', empty.limit)}$"):
        service.hide(cover, hidden, tmp_path / "for-key.png", FOR_KEY)


def test_the_room_with_a_public_key(make_image: ImageFactory, tmp_path: Path) -> None:
    """mode_capacity's room for a public key is 16 bytes less, so that the framing comes out
    of it as for a password. capacity() keeps its meaning."""
    text = tmp_path / "cover.txt"
    text.write_text(TEXT, encoding="utf-8")
    classical = KeyExchange.CLASSICAL

    for cover, research in ((make_image(), False), (make_image(), True), (text, True)):
        with_password = service.mode_capacity(cover, research=research)
        for_key = service.mode_capacity(cover, research=research, key_exchange=classical)

        assert for_key.method == with_password.method
        assert for_key.size == with_password.size - container.RECIPIENT_EXTRA_SIZE
        assert service.capacity(cover, research=research) == with_password.size


def test_a_channel_without_a_wide_prefix_has_no_room_for_a_recipient(tmp_path: Path) -> None:
    """The space cache asks for capacity(32) only from a channel that reads such a prefix
    back: a bare-protocol channel may claim room it couldn't read back."""

    class Bare:
        def capacity(self, prefix_size: int) -> int:
            return 1000 - prefix_size

    cover = tmp_path / "cover.bin"
    cover.write_bytes(b"x")
    space = service_space.carrier_space(
        lambda *_args: Bare(), cover, (0, 0, 0, 0), methods.STANDARD
    )

    assert (space.capacity(0), space.capacity(16), space.capacity(32)) == (1000, 984, 0)
    assert container.framing_size(space, "a", CipherId.AES_GCM, KeyExchange.CLASSICAL) > 1000
    assert service_keys.room_for_key(space, 1000, KeyExchange.CLASSICAL) == 0


def _flat_cover(tmp_path: Path) -> Path:
    pixels = np.random.default_rng(seed=0).integers(0, 256, (120, 160, 3), dtype=np.uint8)
    pixels[:40] = 0
    cover = tmp_path / "cover.png"
    Image.fromarray(pixels).save(cover)

    return cover


def test_the_flat_warning_models_a_recipient_frame(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The estimate's required size becomes the body and the prefix ``service.hide`` writes:
    a 32-byte prefix in the wide lead, and a body without the 16 extra bytes."""
    cover = _flat_cover(tmp_path)
    options = replace(FOR_KEY, is_research=True)
    size = service.capacity(cover, research=True) // 2
    required = service.estimate(cover, "a.bin", size, options).required
    written: list[tuple[int, int]] = []
    modelled: list[tuple[int, int]] = []
    write, flat_blocks = ImageChannel.write, lsb.flat_blocks

    def recorded(channel: ImageChannel, prefix: bytes, body: bytes, seed: bytes | None) -> Any:
        written.append((len(prefix), len(body)))

        return write(channel, prefix, body, seed)

    def model(count: int, body_size: int, share: float, *rest: Any) -> float:
        modelled.append((rest[1], body_size))

        return flat_blocks(count, body_size, share, *rest)

    monkeypatch.setattr(ImageChannel, "write", recorded)
    monkeypatch.setattr(lsb, "flat_blocks", model)
    service.hide(cover, HiddenFile("a.bin", bytes(size)), tmp_path / "out.png", options)
    found = risks.flat_cover(MethodId.LSB, cover, required, key_exchange=KeyExchange.CLASSICAL)

    assert found == "33% of the image is flat colour"
    assert written == modelled == [(frame.PREFIX_SIZE, written[0][1])]


def test_a_wide_lead_meets_more_all_flat_blocks() -> None:
    narrow = lsb.flat_blocks(786_432, 8000, 0.99)

    assert lsb.flat_blocks(786_432, 8000, 0.99, trellis.STANDARD.format, 16) == narrow
    assert lsb.flat_blocks(786_432, 8000, 0.99, trellis.STANDARD.format, 32) > narrow


def test_the_cover_rules_and_the_advice_know_the_key_exchange(
    make_image: ImageFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Standard's flat-cover refusal and the detection advice count a recipient frame."""
    seen: list[KeyExchange | None] = []

    def flat_cover(*_args: object, key_exchange: KeyExchange | None = None, **_kwargs: Any) -> None:
        seen.append(key_exchange)

    def flat_risk(*args: Any) -> None:
        seen.append(args[4])

    monkeypatch.setattr(risks, "flat_cover", flat_cover)
    monkeypatch.setattr(risks, "_flat_risk", flat_risk)
    cover = make_image()

    for options in (WITH_PASSWORD, FOR_KEY):
        assert service.unavailable_reason(options, cover) is None
        estimate = service.estimate(cover, FILE.name, len(FILE.data), options)
        service.detection_risks(options, cover, estimate)

    assert seen == [None, None, KeyExchange.CLASSICAL, KeyExchange.CLASSICAL]
