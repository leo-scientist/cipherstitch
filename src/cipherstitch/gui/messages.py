"""Lines the app builds from the service's messages and the system's errors. No Qt here: the
pages' pure status modules use them too, and the core-only tests import those."""

from pathlib import Path


def sentence(text: str) -> str:
    """``text`` with a full stop: the service's messages have none, the form's lines do."""
    return text if text.endswith(".") else f"{text}."


def cant_read(path: Path, error: OSError) -> str:
    """Why the file a field was given can't be read: gone, or unreadable."""
    return sentence(f"Can't read {path.name}: {error.strerror or type(error).__name__}")


def cant_save(path: Path, error: OSError) -> str:
    """Why a file couldn't be saved at ``path``: a folder that's gone, or not writable."""
    return sentence(f"Can't save {path.name}: {error.strerror or type(error).__name__}")
