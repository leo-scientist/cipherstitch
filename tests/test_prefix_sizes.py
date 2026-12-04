"""A 32-byte prefix, a recipient frame's, through every built-in channel opened from a real
carrier: written, saved, opened again and read back, the body in each order the method
allows. A prefix of up to 16 bytes is read with ``read(0, …)``, a longer one with
``read_prefix`` (container.PrefixReader)."""

from collections.abc import Callable
from pathlib import Path

import numpy as np
import pytest
from PIL import Image

from cipherstitch import container, methods
from cipherstitch.catalog import MethodId
from cipherstitch.container import SEQUENTIAL_SEED, UnitOrder
from cipherstitch.media import audio
from cipherstitch.media.audio import Audio, AudioInfo

from .conftest import skip_unless_method_installed

PREFIX = bytes(range(100, 132))
BODY = bytes(range(200, 100, -1))  # 100 bytes, past a trellis head's 64
SEEDS = {
    UnitOrder.KEYED: bytes(range(32)),
    UnitOrder.PUBLIC: None,
    UnitOrder.SEQUENTIAL: SEQUENTIAL_SEED,
}
RATE = 22050
WORDS = ["a", "manuscript", "keeps", "traces", "of", "what", "was", "written", "before"]


def _png(path: Path) -> None:
    rng = np.random.default_rng(seed=1)
    Image.fromarray(rng.integers(0, 256, (96, 128, 3), dtype=np.uint8)).save(path)


def _jpeg(path: Path) -> None:
    rng = np.random.default_rng(seed=2)
    gradient = np.linspace(0, 255, 320)[None, :] + np.linspace(0, 255, 240)[:, None]
    pixels = np.clip(gradient[..., None] / 2 + rng.normal(0, 30, (240, 320, 3)), 0, 255)
    Image.fromarray(pixels.astype(np.uint8)).save(path, quality=85)


def _noise(path: Path) -> None:
    rng = np.random.default_rng(seed=3)
    samples = rng.integers(-(1 << 15), 1 << 15, size=(8000, 2), dtype=np.int32)
    audio.write(path, Audio(AudioInfo(8000, 2, 8000, 16), samples))


def _music(seconds: int) -> Callable[[Path], None]:
    """Tones under a slow envelope with a little noise: phase coding needs about 6 s of it at
    22.05 kHz for one codeword, echo hiding about 51 s."""

    def write(path: Path) -> None:
        rng = np.random.default_rng(seed=seconds)
        t = np.arange(seconds * RATE) / RATE
        tones = sum(
            np.sin(2 * np.pi * frequency * t) * 0.05 for frequency in rng.uniform(80, 2000, 12)
        )
        mono = tones * (0.6 + 0.4 * np.sin(2 * np.pi * 0.3 * t)) + rng.normal(0, 0.01, t.size)
        samples = (np.stack([mono, mono * 0.9], axis=1) * 26000).round().astype(np.int32)
        audio.write(path, Audio(AudioInfo(t.size, 2, RATE, 16), samples))

    return write


def _text(path: Path) -> None:
    rng = np.random.default_rng(seed=5)
    path.write_text(" ".join(rng.choice(WORDS, size=1500)) + "\n", encoding="utf-8")


def _pdf(path: Path) -> None:
    pikepdf = pytest.importorskip("pikepdf")
    pdf = pikepdf.new()
    pdf.add_blank_page()
    pdf.save(path)


def _docx(path: Path) -> None:
    docx = pytest.importorskip("docx")
    document = docx.Document()

    for index in range(200):
        document.add_paragraph(f"Paragraph {index}: a manuscript keeps traces.")

    document.save(str(path))


CARRIERS: dict[MethodId, tuple[str, Callable[[Path], None]]] = {
    MethodId.LSB: ("cover.png", _png),
    MethodId.DCT: ("cover.jpg", _jpeg),
    MethodId.AUDIO_LSB: ("cover.wav", _noise),
    MethodId.PHASE_CODING: ("cover.wav", _music(8)),
    MethodId.ECHO_HIDING: ("cover.wav", _music(60)),
    MethodId.OBJECT_STREAM: ("cover.pdf", _pdf),
    MethodId.WHITESPACE: ("cover.docx", _docx),
    MethodId.ZERO_WIDTH: ("cover.txt", _text),
    MethodId.LSB_REPLACEMENT: ("cover.png", _png),
}


def _embedding(method: MethodId) -> methods.Embedding:
    embedding = methods.get(method)

    if embedding is None:
        raise LookupError(method)

    return embedding


CASES = [
    (method, candidate.order)
    for method in CARRIERS
    for candidate in _embedding(method).candidates()
]


@pytest.mark.parametrize(
    ("method", "order"), CASES, ids=[f"{method}-{order}" for method, order in CASES]
)
def test_a_32_byte_prefix_round_trips_through_every_channel(
    tmp_path: Path, method: MethodId, order: UnitOrder
) -> None:
    skip_unless_method_installed(method)
    embedding = _embedding(method)
    name, write_cover = CARRIERS[method]
    cover = tmp_path / name
    write_cover(cover)
    channel = embedding.open(cover, methods.STANDARD)
    seed = SEEDS[order]

    assert container.holds_prefix(channel, 32)
    assert channel.capacity(32) >= len(BODY)

    output = tmp_path / f"embedded{embedding.output_suffixes(cover)[0]}"
    channel.write(PREFIX, BODY, seed).save(output)
    reopened = embedding.open(output, methods.STANDARD)

    assert container.read_prefix(reopened, 32) == PREFIX
    assert reopened.read(32, len(BODY), seed) == BODY


def test_the_docx_object_stream_takes_a_32_byte_prefix(tmp_path: Path) -> None:
    embedding = _embedding(MethodId.OBJECT_STREAM)
    cover = tmp_path / "cover.docx"
    _docx(cover)
    embedding.open(cover, methods.STANDARD).write(PREFIX, BODY, None).save(tmp_path / "e.docx")
    reopened = embedding.open(tmp_path / "e.docx", methods.STANDARD)

    assert container.read_prefix(reopened, 32) == PREFIX
    assert reopened.read(32, len(BODY), None) == BODY


class _ReadOnly:
    """A channel of the bare protocol, with no read_prefix: its stream starts with ``data``."""

    def __init__(self, data: bytes) -> None:
        self._data = data

    def capacity(self, prefix_size: int) -> int:
        return len(self._data) - prefix_size

    def stored_limit(self, prefix_size: int) -> int:
        return self.capacity(prefix_size)

    def read(self, prefix_size: int, size: int, seed: bytes | None) -> bytes:
        return self._data[prefix_size : prefix_size + size]

    def write(self, prefix: bytes, body: bytes, seed: bytes | None) -> object:
        return prefix + body


def test_a_channel_without_read_prefix_holds_16_bytes_and_no_more() -> None:
    """The container reads 16 bytes of any channel, and finds no room for a longer prefix
    in one that doesn't read it back on its own."""
    channel = _ReadOnly(bytes(range(64)))

    assert container.holds_prefix(channel, 16)
    assert not container.holds_prefix(channel, 17)
    assert not container.holds_prefix(channel, 32)
    assert container.read_prefix(channel, 16) == bytes(range(16))
    assert container.read_prefix(channel, 32) == b""
