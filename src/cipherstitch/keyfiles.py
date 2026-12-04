"""Keyfiles: a file whose contents join the password in the master key
(docs/format.md#keyfiles)."""

import hashlib
import os
from pathlib import Path

from cipherstitch.errors import CipherStitchError
from cipherstitch.files import regular_file_problem, write_new
from cipherstitch.sizes import format_size

LABEL = b"cipherstitch keyfile"
MIN_SIZE = 32
MAX_SIZE = 16 * 1024 * 1024
NEW_SIZE = 32


def read_key(path: Path) -> bytes:
    """SHA-256 of :data:`LABEL` and the whole file. A missing file keeps its
    ``FileNotFoundError``."""
    problem = regular_file_problem(path)  # before opening: a named pipe would block

    if problem is not None:
        raise CipherStitchError(f"Keyfile {problem}")

    with path.open("rb") as file:
        data = file.read(MAX_SIZE + 1)  # the file may have grown since it was chosen

    if len(data) < MIN_SIZE:
        raise CipherStitchError(
            f"Keyfile {path.name} is too short: it needs at least {format_size(MIN_SIZE)}"
        )

    if len(data) > MAX_SIZE:
        raise CipherStitchError(f"Keyfile {path.name} is over {format_size(MAX_SIZE)}")

    return hashlib.sha256(LABEL + data).digest()


def create(path: Path) -> None:
    """A new keyfile of :data:`NEW_SIZE` random bytes that only its owner can read. Never
    replaces a file, or follows a link, already at ``path``."""
    write_new(path, os.urandom(NEW_SIZE), 0o600)
