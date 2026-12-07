"""A carrier's space as the service counts it: its capacity for each prefix a frame stores,
cached per version of the file, and the values a statistical channel's advice counts. Split
from service.py on 2026-12-07, when it was at 787 lines; the service uses it alone."""

import functools
from dataclasses import dataclass
from pathlib import Path

from cipherstitch import container, kdf, methods
from cipherstitch.container import Capacity
from cipherstitch.methods import Embedding, Opener, Tuning
from cipherstitch.methods.trellis import TrellisChannel
from cipherstitch.recipients import frame as recipient_frame

_CACHE_SIZE = 8
_RECIPIENT_PREFIX = recipient_frame.PREFIX_SIZE


@dataclass(frozen=True, slots=True)
class Space:
    """A carrier's capacity with no prefix, after the 16-byte prefix of plain and password
    frames (a nonce or a salt), and after a recipient frame's 32-byte prefix, 0 when the
    channel holds none, and its counted values if the method is statistical."""

    plain: int
    salted: int
    recipient: int
    elements: int | None

    def capacity(self, prefix_size: int) -> int:
        sizes = {0: self.plain, kdf.SALT_SIZE: self.salted, _RECIPIENT_PREFIX: self.recipient}

        return sizes[prefix_size]


def space(embedding: Embedding, path: Path, tuning: Tuning = methods.STANDARD) -> Space:
    stat = path.stat()
    version = (stat.st_mtime_ns, stat.st_size, stat.st_ino, stat.st_ctime_ns)

    return carrier_space(embedding.open, path, version, tuning)


@functools.lru_cache(maxsize=_CACHE_SIZE)
def carrier_space(
    opener: Opener, path: Path, _version: tuple[int, int, int, int], tuning: Tuning
) -> Space:
    """Cached: the Hide page estimates on every keystroke, and opening a carrier may decode
    all of it. The file's version in the key makes an edited carrier read again: its mtime,
    size, inode and ctime, since a copy that keeps the mtime (``cp -p``) still moves the
    ctime."""
    channel = opener(path, tuning)
    plain, salted = channel.capacity(0), channel.capacity(kdf.SALT_SIZE)
    holds_recipient = container.holds_prefix(channel, _RECIPIENT_PREFIX)
    recipient = channel.capacity(_RECIPIENT_PREFIX) if holds_recipient else 0

    return Space(plain, salted, recipient, element_count(channel))


def element_count(channel: Capacity) -> int | None:
    """The values a statistical channel's capacity counts (risks.advised_size)."""
    return channel.element_count if isinstance(channel, TrellisChannel) else None
