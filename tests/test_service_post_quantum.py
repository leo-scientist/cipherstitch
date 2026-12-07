"""Hybrid post-quantum key exchange through the service, Research mode only (public-key plan
phase 8, D4–D6): the key exchange each mode resolves, the refusals before any work, the
estimates and limits, the size warning, the room, the steps and the public API."""

from dataclasses import replace
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from cryptography.hazmat.backends.openssl.backend import backend
from PIL import Image

import cipherstitch
from cipherstitch import container, extension_loader, key_exchanges, risks, service, standard
from cipherstitch.catalog import CipherId, MethodId
from cipherstitch.errors import CapacityError, NotAvailableError
from cipherstitch.methods import lsb
from cipherstitch.methods.lsb import ImageChannel
from cipherstitch.payload import HiddenFile
from cipherstitch.recipients import frame
from cipherstitch.recipients.keys import Kind, PrivateKey, PublicKey
from cipherstitch.service import HideOptions, KeyExchange

from .conftest import ImageFactory

STRONG = "Correct-Horse-42!"
PQ_READY = PrivateKey(Kind.POST_QUANTUM, bytes(range(32)))
CLASSICAL_KEY = PrivateKey(Kind.CLASSICAL, bytes(range(32)))
FILE = HiddenFile("letter.txt", b"for your eyes only " * 4)
LARGE = (320, 240)  # 20 144 bytes in Research mode: no size warning
POST_QUANTUM_PART = KeyExchange.POST_QUANTUM.kem_size
SIZE_WARNING = (
    "The post-quantum part takes 1.2 KiB, over a quarter of what this file holds. Classical "
    "key exchange takes 16 B."
)


@pytest.fixture(scope="module")
def pq_ready() -> PublicKey:
    return PQ_READY.public_key()


@pytest.fixture(scope="module")
def classical() -> PublicKey:
    return CLASSICAL_KEY.public_key()


def _options(key: PublicKey, *, is_research: bool, post_quantum: bool | None = None) -> HideOptions:
    return HideOptions(
        method=MethodId.LSB, recipient=key, is_research=is_research, post_quantum=post_quantum
    )


def _hide(cover: Path, output: Path, options: HideOptions) -> Path:
    service.hide(cover, FILE, output, options)

    return output


def test_research_hides_post_quantum_for_a_pq_ready_key_by_default(
    make_image: ImageFactory, tmp_path: Path, pq_ready: PublicKey
) -> None:
    """D6: and Standard's reveal finds it with the private key (D12)."""
    options = _options(pq_ready, is_research=True)
    output = _hide(make_image(), tmp_path / "out.png", options)

    assert options.key_exchange is KeyExchange.POST_QUANTUM

    for index, research in enumerate((None, service.ResearchReveal(MethodId.LSB, options.cipher))):
        result = service.reveal(
            output, tmp_path / f"out-{index}", research=research, private_key=PQ_READY
        )

        assert result.path.read_bytes() == FILE.data
        assert result.key_exchange is KeyExchange.POST_QUANTUM


@pytest.mark.parametrize(
    ("is_research", "post_quantum"),
    [(False, None), (False, False), (True, False)],
    ids=["standard", "standard-classical", "research-classical"],
)
def test_a_pq_ready_key_hides_classically_through_its_classical_part(
    make_image: ImageFactory,
    tmp_path: Path,
    pq_ready: PublicKey,
    is_research: bool,
    post_quantum: bool | None,
) -> None:
    """Standard mode never writes a post-quantum frame (D5), nor Research mode when classical
    is chosen."""
    options = _options(pq_ready, is_research=is_research, post_quantum=post_quantum)
    output = _hide(make_image(), tmp_path / "out.png", options)
    result = service.reveal(output, tmp_path / "out", private_key=PQ_READY)

    assert options.key_exchange is KeyExchange.CLASSICAL
    assert result.key_exchange is KeyExchange.CLASSICAL
    assert result.path.read_bytes() == FILE.data


@pytest.mark.parametrize(
    ("kind", "is_research", "refusal"),
    [
        (Kind.POST_QUANTUM, False, standard.POST_QUANTUM_OFF),
        (Kind.CLASSICAL, False, standard.POST_QUANTUM_OFF),
        (Kind.CLASSICAL, True, key_exchanges.CLASSICAL_KEY),
    ],
    ids=["standard", "standard-classical-key", "classical-key"],
)
def test_post_quantum_is_refused_before_any_work(
    make_image: ImageFactory,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    pq_ready: PublicKey,
    classical: PublicKey,
    kind: Kind,
    is_research: bool,
    refusal: str,
) -> None:
    """Asked for in Standard mode, or for a classical key: by ``unavailable_reason``, so
    ``hide_options`` and ``hide`` refuse it before the carrier is opened."""
    key = pq_ready if kind is Kind.POST_QUANTUM else classical
    cover, output = make_image(), tmp_path / "out.png"
    options = _options(key, is_research=is_research, post_quantum=True)

    assert service.unavailable_reason(options, cover) == refusal

    with pytest.raises(NotAvailableError, match=f"^{refusal}$"):
        service.hide_options(
            cover,
            output,
            CipherId.AES_GCM,
            is_research=is_research,
            recipient=key,
            post_quantum=True,
        )

    monkeypatch.setattr(ImageChannel, "write", _never)

    with pytest.raises(NotAvailableError, match=f"^{refusal}$"):
        service.hide(cover, FILE, output, options)


def _never(*_args: Any) -> None:
    raise AssertionError("the carrier was written")


def test_a_key_exchange_choice_needs_a_public_key(make_image: ImageFactory) -> None:
    options = HideOptions(method=MethodId.LSB, password=STRONG, is_research=True)

    for post_quantum in (True, False):
        chosen = replace(options, post_quantum=post_quantum)

        assert service.unavailable_reason(chosen, make_image()) == (
            key_exchanges.NEEDS_A_PUBLIC_KEY
        )
        assert chosen.key_exchange is None


def test_without_mlkem_classical_works_and_post_quantum_is_refused(
    make_image: ImageFactory,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    pq_ready: PublicKey,
) -> None:
    """Research mode's default for a PQ-ready key is refused with the reason, and classical
    key exchange hides and reveals."""
    monkeypatch.setattr(backend, "mlkem_supported", lambda: False)
    cover = make_image()
    unavailable = key_exchanges.POST_QUANTUM_UNAVAILABLE

    for post_quantum in (None, True):
        options = _options(pq_ready, is_research=True, post_quantum=post_quantum)

        assert service.unavailable_reason(options, cover) == unavailable

    with pytest.raises(NotAvailableError, match=r"^Post-quantum encryption needs ML-KEM"):
        service.mode_capacity(cover, research=True, key_exchange=KeyExchange.POST_QUANTUM)

    for index, is_research in enumerate((False, True)):
        options = _options(pq_ready, is_research=is_research, post_quantum=False)
        output = _hide(cover, tmp_path / f"out-{index}.png", options)
        result = service.reveal(output, tmp_path / f"out-{index}", private_key=PQ_READY)

        assert result.key_exchange is KeyExchange.CLASSICAL


@pytest.mark.parametrize("is_research", [False, True])
def test_only_research_mode_makes_post_quantum_keys_and_only_with_mlkem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, is_research: bool
) -> None:
    """The reason comes before the passphrase is checked, and no file is written."""
    path = tmp_path / "me.cskey"

    def make() -> service.PrivateKey:
        return service.new_private_key(
            path, "", is_research=is_research, kind=service.KeyKind.POST_QUANTUM
        )

    if not is_research:
        with pytest.raises(NotAvailableError, match=f"^{standard.POST_QUANTUM_OFF}$"):
            make()

        return

    monkeypatch.setattr(backend, "mlkem_supported", lambda: False)

    with pytest.raises(NotAvailableError, match=r"^Post-quantum encryption needs ML-KEM"):
        make()

    assert not path.exists()


def test_the_estimate_and_the_framing_count_the_resolved_key_exchange(
    make_image: ImageFactory, pq_ready: PublicKey
) -> None:
    """A post-quantum frame takes 1252 bytes more than a classical one, which takes 16 more
    than a password's."""
    cover = make_image(size=LARGE)
    size = len(FILE.data)
    with_password = HideOptions(method=MethodId.LSB, password=STRONG, is_research=True)
    password = service.estimate(cover, FILE.name, size, with_password)
    post_quantum = service.estimate(cover, FILE.name, size, _options(pq_ready, is_research=True))
    classical_options = _options(pq_ready, is_research=True, post_quantum=False)
    classical = service.estimate(cover, FILE.name, size, classical_options)
    extra = container.RECIPIENT_EXTRA_SIZE

    assert classical.required == password.required + extra
    assert post_quantum.required == classical.required + POST_QUANTUM_PART
    assert post_quantum.available == classical.available == password.available


def test_standard_limit_counts_the_classical_part_of_a_pq_ready_key(
    make_image: ImageFactory, pq_ready: PublicKey
) -> None:
    cover = make_image(size=LARGE)
    options = _options(pq_ready, is_research=False)
    with_password = HideOptions(method=MethodId.LSB, password=STRONG)
    estimate = service.estimate(cover, FILE.name, len(FILE.data), options)
    password = service.estimate(cover, FILE.name, len(FILE.data), with_password)

    assert estimate.limit == password.limit
    assert estimate.required == password.required + container.RECIPIENT_EXTRA_SIZE


def test_research_hides_up_to_the_capacity_less_the_post_quantum_frame(
    make_image: ImageFactory, tmp_path: Path, pq_ready: PublicKey
) -> None:
    """The room ``mode_capacity`` gives is exact: the framing of a file named ``""`` comes out
    of it as for a password, and one byte more doesn't fit."""
    cover = make_image()
    room = service.mode_capacity(cover, research=True, key_exchange=KeyExchange.POST_QUANTUM)
    total = service.mode_capacity(cover, research=True)
    options = _options(pq_ready, is_research=True)
    empty = service.estimate(cover, "a", 0, options)
    largest = empty.available - empty.required if empty.available else 0

    assert room.size == total.size - key_exchanges.extra_size(KeyExchange.POST_QUANTUM)

    _hide_size(cover, tmp_path / "fits.png", options, largest)

    with pytest.raises(CapacityError):
        _hide_size(cover, tmp_path / "over.png", options, largest + 1)


def _hide_size(cover: Path, output: Path, options: HideOptions, size: int) -> None:
    service.hide(cover, HiddenFile("a", bytes(size)), output, options)


def test_standard_mode_has_no_room_for_post_quantum(make_image: ImageFactory) -> None:
    with pytest.raises(NotAvailableError, match=f"^{standard.POST_QUANTUM_OFF}$"):
        service.mode_capacity(make_image(), key_exchange=KeyExchange.POST_QUANTUM)


@pytest.mark.parametrize(("size", "is_warned"), [((96, 72), True), (LARGE, False)])
def test_the_size_warning_on_small_carriers(
    make_image: ImageFactory, pq_ready: PublicKey, size: tuple[int, int], is_warned: bool
) -> None:
    """D4: when the post-quantum part takes more than a quarter of the capacity (1781 bytes
    here, 20 144 for the large one). It never refuses: the hide runs."""
    cover = make_image(size=size)
    options = _options(pq_ready, is_research=True)
    estimate = service.estimate(cover, FILE.name, len(FILE.data), options)
    found = service.detection_risks(options, cover, estimate)

    assert (SIZE_WARNING in found) is is_warned
    assert service.unavailable_reason(options, cover) is None


@pytest.mark.parametrize(
    ("is_research", "post_quantum"),
    [(False, None), (True, False)],
    ids=["standard", "research-classical"],
)
def test_no_size_warning_for_classical_key_exchange(
    make_image: ImageFactory,
    pq_ready: PublicKey,
    is_research: bool,
    post_quantum: bool | None,
) -> None:
    """Standard mode never: it uses the classical part of the same key."""
    cover = make_image()
    options = _options(pq_ready, is_research=is_research, post_quantum=post_quantum)
    estimate = service.estimate(cover, FILE.name, len(FILE.data), options)

    assert SIZE_WARNING not in service.detection_risks(options, cover, estimate)


def test_the_size_warning_starts_past_a_quarter() -> None:
    def warns(capacity: int) -> bool:
        fill = risks.Fill(0, capacity, None)
        found = risks.detection_risks(
            MethodId.ZERO_WIDTH, fill=fill, key_exchange=KeyExchange.POST_QUANTUM
        )

        return SIZE_WARNING in found

    threshold = risks.POST_QUANTUM_SHARE * POST_QUANTUM_PART

    assert warns(threshold - 1)
    assert not warns(threshold)
    assert threshold == 5008


def test_the_notes_by_mode_and_choice(pq_ready: PublicKey, classical: PublicKey) -> None:
    def note(key: PublicKey | None, **chosen: Any) -> str | None:
        return service.key_exchange_note(replace(HideOptions(recipient=key), **chosen))

    assert note(None) is None
    assert note(classical) is None
    assert note(pq_ready) == key_exchanges.STANDARD_NOTE
    assert note(pq_ready, is_research=True) == key_exchanges.HYBRID_NOTE
    assert note(pq_ready, is_research=True, post_quantum=False) == (
        key_exchanges.CLASSICAL_PART_NOTE
    )
    assert note(classical, is_research=True) == key_exchanges.CLASSICAL_KEY_NOTE
    assert service.post_quantum_reason(is_research=False) == standard.POST_QUANTUM_OFF
    assert service.post_quantum_reason(is_research=True) is None


def test_the_step_names_hybrid_post_quantum(
    make_image: ImageFactory, tmp_path: Path, pq_ready: PublicKey
) -> None:
    output = tmp_path / "out.png"
    options = _options(pq_ready, is_research=True)
    short = service.short_fingerprint(pq_ready)
    labels = service.hide_step_labels(options, output)
    classical = service.hide_step_labels(replace(options, post_quantum=False), output)
    steps: list[str] = []

    assert labels[0] == f"Encrypting for {short} · hybrid post-quantum · AES-256-GCM"
    assert classical[0] == f"Encrypting for {short} · AES-256-GCM"

    service.hide(make_image(), FILE, output, options, lambda *step: steps.append(step[2]))

    assert steps == [*labels, labels[-1]]


def test_the_flat_warning_models_a_post_quantum_frame(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pq_ready: PublicKey
) -> None:
    """The ML-KEM ciphertext is part of the body the stream holds: the estimate's required
    size becomes the prefix and the body ``service.hide`` writes."""
    pixels = np.random.default_rng(seed=0).integers(0, 256, (240, 320, 3), dtype=np.uint8)
    pixels[:80] = 0
    cover = tmp_path / "cover.png"
    Image.fromarray(pixels).save(cover)
    options = _options(pq_ready, is_research=True)
    size = service.capacity(cover, research=True) // 2
    required = service.estimate(cover, "a", size, options).required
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
    _hide_size(cover, tmp_path / "out.png", options, size)
    exchange = KeyExchange.POST_QUANTUM

    assert risks.flat_cover(MethodId.LSB, cover, required, key_exchange=exchange) is not None
    assert written == modelled == [(frame.PREFIX_SIZE, written[0][1])]


def test_the_api_hides_post_quantum_only_when_research_mode_allows(
    make_image: ImageFactory, secret_file: Path, tmp_path: Path, pq_ready: PublicKey
) -> None:
    """``hide_file`` takes Research mode's default for a PQ-ready key, ``post_quantum=False``
    keeps it classical, and Standard mode refuses ``post_quantum=True``."""
    cover, text = make_image(size=LARGE), pq_ready.text
    found: list[KeyExchange | None] = []

    for index, post_quantum in enumerate((None, False)):
        output = tmp_path / f"out-{index}.png"
        cipherstitch.hide_file(
            cover, secret_file, output, research=True, recipient=text, post_quantum=post_quantum
        )
        found.append(
            service.reveal(output, tmp_path / f"o{index}", private_key=PQ_READY).key_exchange
        )

    assert found == [KeyExchange.POST_QUANTUM, KeyExchange.CLASSICAL]

    with pytest.raises(cipherstitch.NotAvailableError, match=f"^{standard.POST_QUANTUM_OFF}$"):
        cipherstitch.hide_file(
            cover, secret_file, tmp_path / "x.png", recipient=text, post_quantum=True
        )


def test_standard_mode_never_loads_the_extensions_for_a_pq_ready_key(
    make_image: ImageFactory, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pq_ready: PublicKey
) -> None:
    def load() -> extension_loader.Loaded:
        raise AssertionError("Standard mode loaded the extensions")

    monkeypatch.setattr(extension_loader, "load", load)
    cover = make_image()
    options = _options(pq_ready, is_research=False)
    estimate = service.estimate(cover, FILE.name, len(FILE.data), options)

    assert service.detection_risks(options, cover, estimate) == ()
    assert service.key_exchange_note(options) == key_exchanges.STANDARD_NOTE

    _hide(cover, tmp_path / "out.png", options)
