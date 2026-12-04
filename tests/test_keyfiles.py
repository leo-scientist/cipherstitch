"""Keyfiles: reading and making them, and hiding and revealing with one."""

import errno
import hashlib
import os
import signal
import stat
import sys
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import NoReturn

import pytest

import cipherstitch
from cipherstitch import keyfiles, payload, service
from cipherstitch.catalog import CipherId, MethodId
from cipherstitch.errors import CipherStitchError, NoHiddenDataError
from cipherstitch.payload import HiddenFile
from cipherstitch.service import HideOptions, ResearchReveal

from .conftest import ImageFactory

PASSWORD = "quiet harbour 47 lanterns"  # noqa: S105
FILE = HiddenFile("note.txt", b"keyfile " * 10)
# read_key of a file holding bytes 0 to 63. Never regenerate it: hidden data depends on it.
KEYFILE_KEY = "0c4a21c5acf7104bb09dd701fe127d060fe568c4a1a2b3d4ddf9528db1c4f011"
NO_KEYFILE = "A keyfile needs a password and encryption"


@pytest.fixture
def keyfile(tmp_path: Path) -> Path:
    path = tmp_path / "key.bin"
    keyfiles.create(path)

    return path


@pytest.fixture
def other_keyfile(tmp_path: Path) -> Path:
    path = tmp_path / "other.bin"
    keyfiles.create(path)

    return path


def test_the_keyfile_key_is_frozen(tmp_path: Path) -> None:
    path = tmp_path / "k.bin"
    path.write_bytes(bytes(range(64)))

    key = keyfiles.read_key(path)

    assert key.hex() == KEYFILE_KEY
    assert key == hashlib.sha256(keyfiles.LABEL + bytes(range(64))).digest()


@pytest.mark.parametrize("size", [0, keyfiles.MIN_SIZE - 1])
def test_a_short_keyfile_is_refused(tmp_path: Path, size: int) -> None:
    path = tmp_path / "short.bin"
    path.write_bytes(b"k" * size)

    with pytest.raises(CipherStitchError, match=r"^Keyfile short\.bin is too short: it needs at"):
        keyfiles.read_key(path)


def test_a_keyfile_over_the_limit_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(keyfiles, "MAX_SIZE", 64)
    path = tmp_path / "large.bin"
    path.write_bytes(b"k" * 64)
    keyfiles.read_key(path)
    path.write_bytes(b"k" * 65)

    with pytest.raises(CipherStitchError, match=r"^Keyfile large\.bin is over 64 B$"):
        keyfiles.read_key(path)


def test_a_folder_is_no_keyfile(tmp_path: Path) -> None:
    with pytest.raises(CipherStitchError, match="is a folder, not a file"):
        keyfiles.read_key(tmp_path)


@pytest.fixture
def fifo(tmp_path: Path) -> Iterator[Path]:
    """Opening a named pipe blocks until something writes to it: the alarm fails the test
    instead of hanging the run."""
    if not hasattr(os, "mkfifo"):
        pytest.skip("no named pipes on this platform")

    path = tmp_path / "key.fifo"
    os.mkfifo(path)

    def opened(_signal: int, _frame: object) -> None:
        raise TimeoutError("something opened the pipe")

    previous = signal.signal(signal.SIGALRM, opened)
    signal.alarm(5)

    try:
        yield path
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def test_a_named_pipe_is_refused_without_being_opened(fifo: Path) -> None:
    with pytest.raises(CipherStitchError, match="is not a regular file"):
        keyfiles.read_key(fifo)


def test_a_missing_keyfile_keeps_its_error(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        keyfiles.read_key(tmp_path / "missing.bin")


def test_a_new_keyfile_is_random_and_only_its_owner_reads_it(
    keyfile: Path, other_keyfile: Path
) -> None:
    assert len(keyfile.read_bytes()) == keyfiles.NEW_SIZE
    assert keyfile.read_bytes() != other_keyfile.read_bytes()
    assert keyfiles.read_key(keyfile) != keyfiles.read_key(other_keyfile)

    if sys.platform != "win32":
        assert stat.S_IMODE(keyfile.stat().st_mode) == 0o600


def test_a_new_keyfile_never_replaces_a_file_or_follows_a_link(
    keyfile: Path, tmp_path: Path
) -> None:
    kept = keyfile.read_bytes()

    with pytest.raises(CipherStitchError, match=r"^key\.bin already exists$"):
        keyfiles.create(keyfile)

    assert keyfile.read_bytes() == kept

    if sys.platform == "win32":  # symlinks need a privilege on Windows
        return

    link = tmp_path / "link.bin"
    link.symlink_to(tmp_path / "nowhere.bin")

    with pytest.raises(CipherStitchError, match="already exists"):
        keyfiles.create(link)

    assert not (tmp_path / "nowhere.bin").exists()


def test_a_failed_write_leaves_no_keyfile(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def full(descriptor: int, _mode: str) -> NoReturn:
        os.close(descriptor)
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(os, "fdopen", full)
    path = tmp_path / "key.bin"

    with pytest.raises(OSError, match="No space left"):
        keyfiles.create(path)

    assert not path.exists()


def test_standard_mode_reveals_only_with_the_keyfile(
    make_image: ImageFactory, tmp_path: Path, keyfile: Path, other_keyfile: Path
) -> None:
    output = tmp_path / "out.png"
    options = HideOptions(method=MethodId.LSB, password=PASSWORD, keyfile=keyfile)
    service.hide(make_image(), FILE, output, options)

    for wrong in (None, other_keyfile):
        with pytest.raises(NoHiddenDataError, match=f"^{payload.NOT_FOUND_MESSAGE}"):
            service.reveal(output, tmp_path / "wrong", PASSWORD, keyfile=wrong)

    result = service.reveal(output, tmp_path / "out", PASSWORD, keyfile=keyfile)

    assert result.path.read_bytes() == FILE.data


def test_research_mode_reveals_with_the_keyfile(
    make_image: ImageFactory, tmp_path: Path, keyfile: Path
) -> None:
    output = tmp_path / "out.png"
    options = HideOptions(method=MethodId.LSB, password=PASSWORD, is_research=True)
    service.hide(make_image(), FILE, output, replace(options, keyfile=keyfile))
    research = ResearchReveal(MethodId.LSB, CipherId.AES_GCM)

    with pytest.raises(NoHiddenDataError):
        service.reveal(output, tmp_path / "wrong", PASSWORD, research=research)

    result = service.reveal(output, tmp_path / "out", PASSWORD, research=research, keyfile=keyfile)

    assert result.path.read_bytes() == FILE.data


def test_a_bad_keyfile_stops_hiding_before_any_work(
    make_image: ImageFactory, tmp_path: Path
) -> None:
    short = tmp_path / "short.bin"
    short.write_bytes(b"k")
    output = tmp_path / "out.png"
    steps: list[str] = []
    options = HideOptions(method=MethodId.LSB, password=PASSWORD, keyfile=short)

    with pytest.raises(CipherStitchError, match="too short"):
        service.hide(make_image(), FILE, output, options, lambda *step: steps.append(step[2]))

    assert steps == []
    assert not output.exists()


def test_a_bad_keyfile_stops_revealing_before_any_work(
    make_image: ImageFactory, tmp_path: Path
) -> None:
    short = tmp_path / "short.bin"
    short.write_bytes(b"k")
    output_dir = tmp_path / "out"
    steps: list[str] = []

    with pytest.raises(CipherStitchError, match="too short"):
        service.reveal(
            make_image(), output_dir, PASSWORD, lambda *step: steps.append(step[2]), None, short
        )

    assert steps == []
    assert not output_dir.exists()


def test_a_keyfile_needs_a_password_and_encryption(
    make_image: ImageFactory, tmp_path: Path, keyfile: Path
) -> None:
    plain = HideOptions(
        method=MethodId.LSB, cipher=CipherId.NONE, is_research=True, keyfile=keyfile
    )

    with pytest.raises(CipherStitchError, match=f"^{NO_KEYFILE}$"):
        service.hide(make_image(), FILE, tmp_path / "out.png", plain)

    cover = make_image()

    with pytest.raises(CipherStitchError, match=f"^{NO_KEYFILE}$"):
        service.reveal(cover, tmp_path / "out", None, keyfile=keyfile)

    research = ResearchReveal(MethodId.LSB, CipherId.NONE)

    with pytest.raises(CipherStitchError, match=f"^{NO_KEYFILE}$"):
        service.reveal(cover, tmp_path / "out", PASSWORD, research=research, keyfile=keyfile)


def test_the_api_takes_a_keyfile(
    make_image: ImageFactory, secret_file: Path, tmp_path: Path, keyfile: Path
) -> None:
    output = tmp_path / "out.png"
    cipherstitch.hide_file(
        str(make_image(size=(320, 240))),
        str(secret_file),
        str(output),
        PASSWORD,
        keyfile=str(keyfile),
    )

    with pytest.raises(NoHiddenDataError):
        cipherstitch.reveal_file(output, tmp_path / "wrong", PASSWORD)

    revealed = cipherstitch.reveal_file(output, tmp_path / "out", PASSWORD, keyfile=keyfile)

    assert revealed.read_bytes() == secret_file.read_bytes()
