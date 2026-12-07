"""extension_testing's checks: what they catch, and that they leave the loaded extensions as
they were. The examples pass them in test_examples."""

import os
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import numpy as np
import numpy.typing as npt
import pytest
from cryptography.hazmat.backends.openssl.backend import backend
from PIL import Image

from cipherstitch import container, extension_loader, extension_testing, service
from cipherstitch.catalog import CarrierKind, CipherId
from cipherstitch.errors import ExtensionError, NoHiddenDataError, NotAvailableError
from cipherstitch.extensions import (
    Bits,
    CostSpec,
    Domain,
    Extension,
    MethodSpec,
    Order,
    Tuning,
    Units,
)
from cipherstitch.payload import HiddenFile
from tests.extension_fixtures.costs.ones import jpeg_ones
from tests.extension_fixtures.parts import CIPHER, COST, METHOD, ChaChaCopy
from tests.extension_fixtures.working.byte_lsb import ByteChannel, EmbeddedBytes

from .conftest import ImageFactory, use_extensions


class Forgetful(ByteChannel):
    """Writes nothing."""

    def _written(self, writes: Sequence[tuple[Units, Bits]]) -> EmbeddedBytes:
        return EmbeddedBytes(self._values.tobytes())


class Greedy(ByteChannel):
    """Claims a byte more than it holds."""

    def __init__(self, path: Path, tuning: Tuning) -> None:
        super().__init__(path, tuning)
        self.unit_count += 8


class PrefixForgetful(ByteChannel):
    """Reads back no recipient frame's prefix it wrote."""

    def read_prefix(self, size: int) -> bytes:
        return bytes(size)


class Bare:
    """ByteChannel behind the bare protocol: it has no read_prefix."""

    def __init__(self, path: Path, tuning: Tuning) -> None:
        self._channel = ByteChannel(path, tuning)

    def capacity(self, prefix_size: int) -> int:
        return self._channel.capacity(prefix_size)

    def stored_limit(self, prefix_size: int) -> int:
        return self._channel.stored_limit(prefix_size)

    def read(self, prefix_size: int, size: int, seed: bytes | None) -> bytes:
        return self._channel.read(prefix_size, size, seed)

    def write(self, prefix: bytes, body: bytes, seed: bytes | None) -> EmbeddedBytes:
        return self._channel.write(prefix, body, seed)


def _spec(channel: type[ByteChannel] | type[Bare], order: Order = Order.SEQUENTIAL) -> MethodSpec:
    return MethodSpec("checked", 220, "Checked", CarrierKind.DOCUMENT, (".fxb",), channel, order)


@pytest.fixture
def cover(tmp_path: Path) -> Path:
    path = tmp_path / "cover.fxb"
    path.write_bytes(os.urandom(2048))

    return path


@pytest.mark.parametrize("order", list(Order))
def test_a_working_method_passes(cover: Path, order: Order) -> None:
    extension_testing.check_method(_spec(ByteChannel, order), cover)


@pytest.mark.parametrize("order", list(Order))
def test_a_channel_that_holds_a_wide_prefix_gets_a_recipient_round_trip(
    monkeypatch: pytest.MonkeyPatch, cover: Path, order: Order
) -> None:
    """In every order the method allows, and once more at its largest payload (D12)."""
    keys: list[object] = []
    reveal = service.reveal

    def spy(*args: object, **kwargs: object) -> service.RevealResult:
        keys.append(kwargs.get("private_key"))

        return reveal(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(service, "reveal", spy)
    extension_testing.check_method(_spec(ByteChannel, order), cover)
    orders = len(container.UnitOrder) if order is Order.KEYED_IF_ENCRYPTED else 1

    assert len([key for key in keys if key is not None]) == orders + 1


def _key_kinds_revealed(monkeypatch: pytest.MonkeyPatch) -> list[service.KeyKind]:
    """The kind of every private key the checks reveal with, from now on."""
    kinds: list[service.KeyKind] = []
    reveal = service.reveal

    def spy(*args: object, **kwargs: object) -> service.RevealResult:
        key = kwargs.get("private_key")

        if isinstance(key, service.PrivateKey):
            kinds.append(key.kind)

        return reveal(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(service, "reveal", spy)

    return kinds


@pytest.mark.parametrize("order", list(Order))
def test_a_cover_with_room_gets_a_post_quantum_round_trip(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, order: Order
) -> None:
    """A PQ-ready key too, with hybrid post-quantum key exchange: in every order, and once
    more at its largest payload. One bit a byte, so 16 KiB hold the frame's 1.3 KB."""
    roomy = tmp_path / "roomy.fxb"
    roomy.write_bytes(os.urandom(16384))
    kinds = _key_kinds_revealed(monkeypatch)
    extension_testing.check_method(_spec(ByteChannel, order), roomy)
    orders = len(container.UnitOrder) if order is Order.KEYED_IF_ENCRYPTED else 1

    assert kinds.count(service.KeyKind.CLASSICAL) == orders + 1
    assert kinds.count(service.KeyKind.POST_QUANTUM) == orders + 1


def test_the_post_quantum_round_trip_needs_room_and_ml_kem(
    monkeypatch: pytest.MonkeyPatch, cover: Path, tmp_path: Path
) -> None:
    """A cover too small for the post-quantum frame, or no ML-KEM, is no failure: only the
    classical key's round trips run."""
    kinds = _key_kinds_revealed(monkeypatch)
    extension_testing.check_method(_spec(ByteChannel), cover)

    assert kinds == [service.KeyKind.CLASSICAL] * 2

    kinds.clear()
    roomy = tmp_path / "roomy.fxb"
    roomy.write_bytes(os.urandom(16384))
    monkeypatch.setattr(backend, "mlkem_supported", lambda: False)
    extension_testing.check_method(_spec(ByteChannel), roomy)

    assert kinds == [service.KeyKind.CLASSICAL] * 2


def test_a_recipient_frame_that_doesnt_come_back_is_caught(cover: Path) -> None:
    message = r"^Revealing a payload for a public key encrypted with AES-256-GCM failed: Couldn't"

    with pytest.raises(AssertionError, match=message):
        extension_testing.check_method(_spec(PrefixForgetful), cover)


def test_a_channel_without_read_prefix_skips_the_recipient_round_trip(
    monkeypatch: pytest.MonkeyPatch, cover: Path
) -> None:
    recipients: list[object] = []
    hide = service.hide

    def spy(*args: Any, **kwargs: Any) -> None:
        recipients.append(args[3].recipient)
        hide(*args, **kwargs)

    monkeypatch.setattr(service, "hide", spy)
    extension_testing.check_method(_spec(Bare), cover)

    assert recipients
    assert set(recipients) == {None}


def test_the_service_refuses_a_recipient_for_a_channel_without_read_prefix(
    cover: Path, tmp_path: Path
) -> None:
    """Its frame couldn't be read back: no room in the estimate, and hiding is refused before
    any work."""
    recipient = service.PrivateKey(service.KeyKind.CLASSICAL, bytes(32)).public_key()
    options = service.HideOptions(
        CarrierKind.DOCUMENT, "checked", is_research=True, recipient=recipient
    )
    hidden = HiddenFile("a.txt", b"x")

    with extension_loader.alone("bare", Extension(methods=(_spec(Bare),))):
        estimate = service.estimate(cover, hidden.name, len(hidden.data), options)

        assert estimate.available is not None
        assert estimate.required > estimate.available

        with pytest.raises(NotAvailableError, match=f"^{container.NO_RECIPIENT_PREFIX}$"):
            service.hide(cover, hidden, tmp_path / "out.fxb", options)


def test_a_working_cipher_passes() -> None:
    extension_testing.check_cipher(replace(CIPHER, cipher=ChaChaCopy()))


def test_the_rules_come_first(cover: Path) -> None:
    with pytest.raises(AssertionError, match=r"breaks the rules:\nmethod 'rule-method': the wire"):
        extension_testing.check_method(replace(METHOD, wire_id=999), cover)

    with pytest.raises(AssertionError, match=r"breaks the rules:\ncipher 'fernet': the id fernet"):
        extension_testing.check_cipher(replace(CIPHER, id="fernet"))


def test_a_payload_that_doesnt_come_back_is_caught(cover: Path) -> None:
    with pytest.raises(AssertionError, match=r"^Revealing a plain payload failed: Couldn't reveal"):
        extension_testing.check_method(_spec(Forgetful), cover)


def test_a_capacity_the_channel_cant_hold_is_caught(cover: Path) -> None:
    message = (
        r"^Hiding a plain payload of \d+ bytes failed: The extension test_extension_testing "
        r"failed: ValueError"
    )

    with pytest.raises(AssertionError, match=message):
        extension_testing.check_method(_spec(Greedy), cover)


def test_a_cover_too_small_is_named(tmp_path: Path) -> None:
    small = tmp_path / "small.fxb"
    small.write_bytes(bytes(200))

    with pytest.raises(AssertionError, match=r"^Hiding a plain payload failed: small\.fxb is too"):
        extension_testing.check_method(_spec(ByteChannel), small)


def test_one_byte_more_must_be_refused(monkeypatch: pytest.MonkeyPatch, cover: Path) -> None:
    def one_less(*args: object) -> int:
        return container.max_data_size(*args) - 1  # type: ignore[arg-type]

    monkeypatch.setattr(extension_testing, "container", SimpleNamespace(max_data_size=one_less))

    with pytest.raises(AssertionError, match=r"of \d+ bytes raised no CapacityError$"):
        extension_testing.check_method(_spec(ByteChannel), cover)


def test_a_cover_that_already_holds_a_payload_is_caught(
    monkeypatch: pytest.MonkeyPatch, cover: Path, tmp_path: Path
) -> None:
    loaded = use_extensions(monkeypatch, "working")
    embedded = tmp_path / "embedded.fxb"
    options = service.HideOptions(CarrierKind.DOCUMENT, "byte-lsb", CipherId.NONE, is_research=True)
    service.hide(cover, HiddenFile("a.txt", b"already here"), embedded, options)
    spec = replace(_spec(ByteChannel), id="byte-lsb", wire_id=200)

    with pytest.raises(AssertionError, match=r"^Revealing the untouched cover with byte-lsb found"):
        extension_testing.check_method(spec, embedded)

    assert extension_loader.load() is loaded  # the folder's extensions are back


def test_the_checked_spec_is_loaded_alone(monkeypatch: pytest.MonkeyPatch, cover: Path) -> None:
    use_extensions(monkeypatch, "working")
    seen: list[tuple[str, ...]] = []
    reveal = service.reveal

    def spy(*args: object, **kwargs: object) -> service.RevealResult:
        seen.append(tuple(m.entry.id for m in extension_loader.load().methods))

        return reveal(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(service, "reveal", spy)
    extension_testing.check_method(_spec(ByteChannel), cover)

    assert set(seen) == {("checked",)}
    assert extension_loader.find_method("checked") is None


def test_other_bytes_are_caught(monkeypatch: pytest.MonkeyPatch, cover: Path) -> None:
    reveal = service.reveal

    def altered(*args: object, **kwargs: object) -> service.RevealResult:
        result = reveal(*args, **kwargs)  # type: ignore[arg-type]
        result.path.write_bytes(b"other")

        return result

    monkeypatch.setattr(service, "reveal", altered)

    with pytest.raises(AssertionError, match=r"^Revealing a plain payload gave back other bytes"):
        extension_testing.check_method(_spec(ByteChannel), cover)


def test_a_failure_to_find_nothing_is_reported(
    monkeypatch: pytest.MonkeyPatch, cover: Path
) -> None:
    reveal = service.reveal

    def fails_on_the_cover(path: Path, *args: object, **kwargs: object) -> service.RevealResult:
        if path == cover:
            raise ExtensionError("checked", "ValueError: boom")

        return reveal(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(service, "reveal", fails_on_the_cover)
    message = r"^Revealing the untouched cover with checked failed: The extension checked failed"

    with pytest.raises(AssertionError, match=message):
        extension_testing.check_method(_spec(ByteChannel), cover)


def test_a_working_cost_function_passes(make_image: ImageFactory) -> None:
    extension_testing.check_cost(COST, make_image())


@pytest.mark.parametrize("suffix", [".jpg", ".png"])
def test_a_working_jpeg_cost_function_passes(tmp_path: Path, suffix: str) -> None:
    """A PNG is a precover, which DCT compresses first."""
    pytest.importorskip("jpeglib")
    rng = np.random.default_rng(seed=2)
    cover = tmp_path / f"cover{suffix}"
    Image.fromarray(rng.integers(0, 256, size=(96, 128, 3), dtype=np.uint8)).save(cover)
    extension_testing.check_cost(CostSpec("ones", "Ones", Domain.JPEG, jpeg_ones), cover)


def _nan(colors: npt.NDArray[np.uint8], rate: float) -> npt.NDArray[np.float32]:
    return np.full(colors.shape, np.nan, dtype=np.float32)


def test_a_cost_function_is_checked_by_the_rules_then_on_the_cover(
    make_image: ImageFactory, tmp_path: Path
) -> None:
    cover = make_image()

    with pytest.raises(AssertionError, match=r"breaks the rules:\ncost function 'hill': the id"):
        extension_testing.check_cost(replace(COST, id="hill"), cover)

    nan = (
        r"^Computing the costs of cover\.png failed: The extension test_extension_testing "
        r"failed: its costs hold NaN$"
    )

    with pytest.raises(AssertionError, match=nan):
        extension_testing.check_cost(replace(COST, costs=_nan), cover)

    text = tmp_path / "cover.txt"
    text.write_text("not a picture", encoding="utf-8")

    with pytest.raises(AssertionError, match=r"^Computing the costs of cover\.txt failed: "):
        extension_testing.check_cost(COST, text)


@pytest.mark.parametrize(
    ("finds", "message"),
    [
        (False, r"in Standard mode failed: No hidden data found"),
        (True, r"in Standard mode gave back other bytes$"),
    ],
)
def test_a_standard_reveal_that_misses_the_payload_is_caught(
    monkeypatch: pytest.MonkeyPatch, make_image: ImageFactory, finds: bool, message: str
) -> None:
    reveal = service.reveal

    def research_only(*args: object, **kwargs: object) -> service.RevealResult:
        if kwargs.get("research") is not None:
            return reveal(*args, **kwargs)  # type: ignore[arg-type]

        if not finds:
            raise NoHiddenDataError("No hidden data found")

        result = reveal(*args, **kwargs)  # type: ignore[arg-type]
        result.path.write_bytes(b"other")

        return result

    monkeypatch.setattr(service, "reveal", research_only)

    with pytest.raises(AssertionError, match=f"^Revealing a payload encrypted with .*{message}"):
        extension_testing.check_cost(COST, make_image())
