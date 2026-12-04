"""File checks and writes that readers and writers share. It imports nothing of the engine or
the service, so either can use it without an import cycle."""

import os
import stat
from pathlib import Path, PurePath

from cipherstitch.errors import CipherStitchError


def regular_file_problem(path: PurePath) -> str | None:
    """Why no reader may open ``path``: it exists but is a folder, a named pipe, a socket or
    a device. Opening a pipe blocks until something writes to it, so every check and entry
    point asks before any reader does. A missing file is left to its reader, which names it."""
    try:
        mode = Path(path).stat().st_mode
    except OSError:
        return None

    if stat.S_ISREG(mode):
        return None

    problem = "a folder, not a file" if stat.S_ISDIR(mode) else "not a regular file"

    return f"{path.name or path} is {problem}"


def write_new(path: Path, data: bytes, mode: int) -> None:
    """``data`` in a new file at ``path`` with the permissions ``mode`` (before the umask).
    Never replaces a file, or follows a link, already at ``path``, and a failed write leaves
    no partial file behind."""
    # O_BINARY: on Windows a descriptor opens in text mode, which would write 0A as 0D 0A.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)

    try:
        descriptor = os.open(path, flags, mode)
    except FileExistsError as exc:
        raise CipherStitchError(f"{path.name} already exists") from exc

    try:
        with os.fdopen(descriptor, "wb") as file:
            file.write(data)
    except BaseException:
        path.unlink(missing_ok=True)  # O_EXCL made the file ours
        raise
