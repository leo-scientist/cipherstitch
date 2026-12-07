"""The service's keys: keyfiles, suggested passphrases, and the key pairs of hiding for a
public key (recipients/keys.py). Split from service.py on 2026-12-04, when it was at 747
lines. The service re-exports the public names, so the front ends call
``service.read_public_key`` and so on. The rest are helpers of the service's own."""

from pathlib import Path

from cipherstitch import (
    catalog,
    container,
    key_exchanges,
    keyfiles,
    passphrase,
    service_types,
    standard,
)
from cipherstitch.container import Capacity
from cipherstitch.errors import CipherStitchError, NotAvailableError, WeakPasswordError
from cipherstitch.files import regular_file_problem
from cipherstitch.params.settings import STANDARD as STANDARD_SETTINGS
from cipherstitch.params.settings import Settings
from cipherstitch.password import password_strength
from cipherstitch.recipients import keys
from cipherstitch.recipients.frame import KeyExchange
from cipherstitch.recipients.keys import Kind, PrivateKey, PublicKey
from cipherstitch.service_types import HideOptions, PrivateKeyFile

UNLOCKING = "Unlocking the private key"  # the step before a reveal with a private key file
PRIVATE_KEY_NEEDS_A_CIPHER = "Revealing with a private key needs encryption"
_SHORT_FINGERPRINT_GROUPS = 2

new_passphrase = passphrase.generate
new_keyfile = keyfiles.create
unlock_private_key = keys.unlock
save_public_key = keys.save_public_key


def check_keyfile(path: Path) -> None:
    """Raises why ``path`` can't be a keyfile: a front end checks it as it is chosen, or before
    asking for the password."""
    keyfiles.read_key(path)


def check_private_key(path: Path) -> None:
    """Raises why ``path`` can't be a private key file before its passphrase is asked for: a
    folder, a named pipe, a file that can't be read (a missing one keeps its
    ``FileNotFoundError``), or one of another size than every private key file has, such as
    a photo or a .cspub file chosen by mistake. Whether a file of that size holds a key shows
    only when it unlocks: its bytes look random."""
    problem = regular_file_problem(path)  # before opening: a named pipe would block

    if problem is not None:
        raise CipherStitchError(f"Private key {problem}")

    with path.open("rb") as file:
        size = len(file.read(keys.FILE_SIZE + 1))

    if size != keys.FILE_SIZE:  # keys.unlock refuses it too, in a wrong passphrase's words
        raise CipherStitchError(f"{path.name} isn't a CipherStitch private key")


def keyfile_key(keyfile: Path | None, *, is_encrypted: bool, has_password: bool) -> bytes | None:
    """The keyfile's key, read before any work. A keyfile only adds to a password."""
    if keyfile is None:
        return None

    if not (is_encrypted and has_password):
        raise CipherStitchError("A keyfile needs a password and encryption")

    return keyfiles.read_key(keyfile)


def read_public_key(source: str | Path) -> PublicKey:
    """The public key in ``source``: its text (``ciphst1…``) when a ``str``, pasted text
    included, or a .cspub file when a ``Path``. Raises ``InvalidPublicKeyError`` (or its
    ``DamagedPublicKeyError``) for anything else; a missing file keeps its
    ``FileNotFoundError``."""
    if isinstance(source, Path):
        return keys.read_public_key(source)

    return keys.parse_public_key(source)


def read_recipient(value: str | Path) -> PublicKey:
    """The public key ``value`` names, as the API and the command line take it: a ``str``
    that starts as key text does (``ciphst1…`` or ``ciphstpq1…``, whitespace and case aside)
    is the key, any other ``str`` and every ``Path`` a .cspub file's path. Raises as
    :func:`read_public_key` does."""
    if isinstance(value, str) and keys.is_key_text(value):
        return keys.parse_public_key(value)

    return keys.read_public_key(Path(value))


def check_recipient(source: str | Path) -> None:
    """Raises why ``source`` (as :func:`read_public_key` takes it) can't be a recipient's key:
    a front end checks it as a key is pasted or chosen."""
    read_public_key(source)


def new_private_key(
    path: Path,
    passphrase: str,
    *,
    is_research: bool = False,
    settings: Settings = STANDARD_SETTINGS,
    kind: Kind = Kind.CLASSICAL,
) -> PrivateKey:
    """A new private key, saved to ``path`` locked with ``passphrase``, which the mode checks
    as it checks a password: Standard mode needs a very strong one, Research mode what
    ``crypto.minpw`` sets, and both one that isn't empty. Only Research mode makes
    post-quantum keys, and only with ML-KEM. Never replaces a file at ``path``."""
    if kind is Kind.POST_QUANTUM:
        reason = key_exchanges.post_quantum_reason(is_research=is_research)

        if reason is not None:
            raise NotAvailableError(reason)

    if not passphrase:
        raise CipherStitchError("A private key needs a passphrase")

    minimum = service_types.min_password_strength(is_research, settings)

    if password_strength(passphrase) < minimum:
        reason = standard.weak_password(minimum, is_research=is_research, what="passphrase")
        raise WeakPasswordError(reason)

    return keys.create_private_key(path, passphrase, kind)


def recipient_problem(options: HideOptions) -> str | None:
    """Why ``options`` can't hide for their recipient: a public key takes no password and no
    keyfile, and always encrypts (D11), and its key exchange must be one the mode and the key
    allow (key_exchanges.problem). ``None`` without a recipient or a key exchange chosen."""
    exchange_problem = key_exchanges.problem(
        options.recipient, is_research=options.is_research, post_quantum=options.post_quantum
    )

    if options.recipient is None:
        return exchange_problem

    if options.password:
        return container.NOT_BOTH_KEYS

    if options.keyfile is not None:
        return container.RECIPIENT_TAKES_NO_KEYFILE

    if not options.is_encrypted:
        return container.RECIPIENT_NEEDS_A_CIPHER

    return exchange_problem


def key_exchange_note(options: HideOptions) -> str | None:
    """What a front end says about the key exchange of ``options``' hide for a public key:
    that Standard mode uses a PQ-ready key's classical part, or in Research mode which part
    it uses and what that adds. ``None`` for a classical key in Standard mode or without a
    recipient."""
    return key_exchanges.note(
        options.recipient, is_research=options.is_research, post_quantum=options.post_quantum
    )


def short_fingerprint(key: PublicKey) -> str:
    """The first groups of ``key``'s fingerprint, ``4F2A 9C1B…``: enough to tell whom a file
    is for in a step or a status line."""
    groups = key.fingerprint.split()[:_SHORT_FINGERPRINT_GROUPS]

    return f"{' '.join(groups)}…"


def unlocked_key(private_key: PrivateKey | PrivateKeyFile | None) -> PrivateKey | None:
    """``private_key``, or the key in its file. A wrong passphrase raises ``UnlockError``,
    which names the key file."""
    if isinstance(private_key, PrivateKeyFile):
        return keys.unlock(private_key.path, private_key.passphrase)

    return private_key


def room_for_key(space: Capacity, size: int, key_exchange: KeyExchange) -> int:
    """``size``, the carrier space a payload may take, less what a recipient frame with
    ``key_exchange`` takes beyond a password frame (both with the default cipher). 0 when not
    even an empty file fits a recipient frame, as in a channel that holds no 32-byte prefix."""
    cipher = catalog.DEFAULT_CIPHER
    framing = container.framing_size(space, "", cipher, key_exchange)

    if framing > space.capacity(0):
        return 0

    return max(size - (framing - container.framing_size(space, "", cipher)), 0)
