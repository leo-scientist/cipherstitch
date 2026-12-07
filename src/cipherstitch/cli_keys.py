"""The command line's keys: the ``keygen`` and ``pubkey`` commands, the public key that
``hide -r`` hides for and its key exchange (``--pq``, ``--classical``), the private key that
``reveal -k`` unlocks, the room ``capacity`` gives a payload hidden for a public key, and
the prompts for passwords and passphrases. Split from cli.py, which was at 613 lines. See
docs/user-guide.md#public-keys."""

import argparse
import getpass
import sys
from pathlib import Path

from cipherstitch import catalog, key_exchanges, service
from cipherstitch.container import NOT_BOTH_KEYS, RECIPIENT_TAKES_NO_KEYFILE
from cipherstitch.errors import CipherStitchError, NoHiddenDataError, NotAvailableError
from cipherstitch.service import HideOptions, KeyExchange, ModeCapacity, PrivateKey, PublicKey

_ADVICE = (
    "Read the fingerprint to anyone who sends you files, in person or by phone, so they can "
    "check that the public key they hold is yours"
)
_KEY_TEXT = "A public key starts with ciphst1 or ciphstpq1"
# After reveal -k, which tries plain frames first, found an unencrypted payload
PLAIN_NOT_FOR_THE_KEY = (
    "the file was hidden without encryption, not for your key, so nothing proves who hid it "
    "or that it is unchanged"
)
_CONFLICTS = {"--encrypt": NOT_BOTH_KEYS, "--keyfile": RECIPIENT_TAKES_NO_KEYFILE}  # -r refuses
_EXCHANGE_FLAGS = {True: "--pq", False: "--classical"}
_ROOM_LABELS = {
    KeyExchange.CLASSICAL: "For a public key",
    KeyExchange.POST_QUANTUM: "For hybrid post-quantum key exchange",
}
_PQ_READY = (
    "This public key is PQ-ready, about 2000 characters long. Anyone can send to it with "
    "classical key exchange, and senders in Research mode can also use its post-quantum part"
)


class KeyNotFoundError(NoHiddenDataError):
    """Nothing found with a private key. The hint names the key's fingerprint, so that the
    user can ask the sender which key they hid the file for."""

    def __init__(self, error: NoHiddenDataError, key: PrivateKey) -> None:
        super().__init__(str(error))
        self.fingerprint = key.public_key().fingerprint


def ask_secret(noun: str, prompt: str | None = None) -> str:
    """A password or passphrase typed without echo at ``prompt`` (``noun`` by default). An
    empty one is refused, and closed input says that none was given."""
    secret = _typed(prompt or noun, noun)

    if not secret:
        raise CipherStitchError(f"{noun} must not be empty")

    return secret


def ask_new_secret(noun: str) -> str:
    """A new password or passphrase, typed twice."""
    secret = ask_secret(noun)

    if _typed(f"Repeat {noun.lower()}", noun) != secret:
        raise CipherStitchError(f"{noun}s do not match")

    return secret


def _typed(prompt: str, noun: str) -> str:
    try:
        return getpass.getpass(f"{prompt}: ")
    except EOFError as exc:  # input closed at the prompt
        raise CipherStitchError(f"no {noun.lower()} given") from exc


def recipient(args: argparse.Namespace) -> PublicKey | None:
    """``hide -r``'s public key, read before any other work: its text, or a .cspub file's
    path (``service.read_recipient``). A public key takes no password and no keyfile, and
    only a public key has a key exchange to choose."""
    if args.recipient is None:
        if args.post_quantum is not None:
            raise CipherStitchError(f"{_EXCHANGE_FLAGS[args.post_quantum]} needs --recipient")

        return None

    conflict = "--encrypt" if args.encrypt else "--keyfile" if args.keyfile is not None else None

    if conflict is not None:
        reason = _CONFLICTS[conflict]
        raise CipherStitchError(f"--recipient and {conflict} don't go together. {reason}")

    try:
        return service.read_recipient(args.recipient)
    except FileNotFoundError as exc:
        raise CipherStitchError(
            f"{args.recipient} is not a public key or a file. {_KEY_TEXT}"
        ) from exc


def tell_recipient(key: PublicKey, options: HideOptions) -> None:
    """Whom ``hide -r`` hides for with ``options``, so that the sender can check the
    fingerprint, and the key exchange with the service's note on it. A classical key in
    Standard mode needs none."""
    _tell(
        f"Hiding for the public key with the fingerprint {key.fingerprint}. Check it with the "
        "recipient, in person or by phone"
    )
    note, exchange = service.key_exchange_note(options), options.key_exchange

    if note is not None and exchange is not None:
        _tell(f"Key exchange: {key_exchanges.NAMES[exchange]}. {note}")


def unlock(path: Path) -> PrivateKey:
    """The private key in ``path``. Its passphrase is asked for once the file can be read, and
    a wrong one raises the service's ``UnlockError``, which names the key file."""
    service.check_private_key(path)
    passphrase = ask_secret("Passphrase", f"Passphrase for {path.name}")

    return service.unlock_private_key(path, passphrase)


def key_hint(error: NoHiddenDataError) -> str | None:
    """The hint after a reveal with a private key found nothing: the sender may have hidden
    the file for another key."""
    if not isinstance(error, KeyNotFoundError):
        return None

    return f"ask the sender which fingerprint they hid it for. This key's is {error.fingerprint}"


def key_room(
    carrier: Path,
    in_standard: ModeCapacity | None,
    in_research: ModeCapacity,
    *,
    with_extensions: bool,
    key_exchange: KeyExchange = KeyExchange.CLASSICAL,
) -> str:
    """``ciphst capacity``'s second line: the room for a payload hidden for a public key, whose
    frame takes 16 bytes more than a password's, or with ``--research`` its third, for hybrid
    post-quantum key exchange (Research mode's alone: ``in_standard`` ``None``). A mode the
    first line left out (``in_standard`` ``None``) stays out, and a mode whose cover rules
    refuse the key's frame, or that can't make it, gives its reason."""
    sizes, reasons = [], []

    for mode, found in (("Standard", in_standard), ("Research", in_research)):
        if found is None:
            continue

        try:
            room = service.mode_capacity(
                carrier,
                research=mode == "Research",
                with_extensions=with_extensions,
                key_exchange=key_exchange,
            )
        except NotAvailableError as exc:
            reasons.append(str(exc))
            continue

        name = catalog.method(room.method).name
        method = "" if room.method == found.method else f" with {name}"
        sizes.append(f"{room.size} bytes in {mode} mode{method}")

    found_sizes = ", ".join(sizes)
    parts = [found_sizes, *reasons] if found_sizes else reasons

    return f"{_ROOM_LABELS[key_exchange]}: {'. '.join(parts)}"


def add_commands(commands: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    keygen = commands.add_parser(
        "keygen",
        help="make a key pair, so that others can hide files for you with your public key. "
        "Asks for a passphrase that locks the private key file, saves the private key at "
        "PATH and prints the public key. It never replaces a file",
    )
    keygen.add_argument("path", type=Path, help="where to save the private key (.cskey)")
    keygen.add_argument(
        "--public", type=Path, metavar="PATH", help="also save the public key in this .cspub file"
    )
    keygen.add_argument(
        "--research",
        action="store_true",
        help="Research mode's passphrase minimum (strong) instead of Standard mode's (very strong)",
    )
    keygen.add_argument(
        "--pq",
        action="store_true",
        help="with --research, a PQ-ready key: it adds a post-quantum part that senders in "
        "Research mode can use (built on IETF drafts), and its public key is about 2000 "
        "characters. Anyone can still send to it classically",
    )
    keygen.set_defaults(handler=_keygen)

    pubkey = commands.add_parser(
        "pubkey",
        help="print the public key of a private key file, after asking for its passphrase: "
        "to get a lost .cspub file back",
    )
    pubkey.add_argument("path", type=Path, help="the private key file (.cskey)")
    pubkey.add_argument(
        "--public", type=Path, metavar="PATH", help="also save the public key in this .cspub file"
    )
    pubkey.set_defaults(handler=_pubkey)


def _keygen(args: argparse.Namespace) -> None:
    """The public key on stdout, so that ``ciphst keygen me.cskey > me.pub`` works, and the
    rest on stderr. The key and the private key's line come before the .cspub is saved, so
    that a failed save leaves no private key the user wasn't told about. ``--pq`` is refused
    before the passphrase is asked for, as an existing path is."""
    kind = service.KeyKind.POST_QUANTUM if args.pq else service.KeyKind.CLASSICAL

    if args.pq:
        refusal = service.post_quantum_reason(is_research=args.research)

        if refusal is not None:
            raise NotAvailableError(refusal if args.research else f"{refusal} (--research)")

    _check_new_files(args.path, args.public)
    passphrase = ask_new_secret("Passphrase")
    private = service.new_private_key(args.path, passphrase, is_research=args.research, kind=kind)
    key = private.public_key()
    print(key.text, flush=True)  # before the stderr lines, also when both go to one pipe
    _tell(f"Saved the private key to {args.path}")

    if args.public is not None:
        _save_public_key(key, args.public, args.path)
        _tell(f"Saved the public key to {args.public}")

    if args.pq:
        _tell(_PQ_READY)

    _tell(
        f"Fingerprint: {key.fingerprint}",
        _ADVICE,
        f"Keep {args.path.name} and its passphrase safe. If you lose either one, files sent to "
        "this key can't be revealed by anyone",
    )


def _pubkey(args: argparse.Namespace) -> None:
    if args.public is not None:
        _check_new_files(args.public)

    key = unlock(args.path).public_key()

    if args.public is not None:
        service.save_public_key(args.public, key)

    print(key.text, flush=True)
    saved = () if args.public is None else (f"Saved the public key to {args.public}",)
    _tell(*saved, f"Fingerprint: {key.fingerprint}", _ADVICE)


def _save_public_key(key: PublicKey, public: Path, private: Path) -> None:
    """``keygen --public``'s save, after the private key's: a failure says that the private
    key is there, and how to save its public key once the problem is solved."""
    try:
        service.save_public_key(public, key)
    except (CipherStitchError, OSError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
        raise CipherStitchError(
            f"Couldn't save the public key to {public}: {reason}. The private key is saved, "
            f"and ciphst pubkey {private} --public {public} saves its public key later"
        ) from exc


def _check_new_files(*paths: Path | None) -> None:
    """Before the passphrase is typed: the writers refuse these too, but only after it, and
    keygen's private key would be saved by then."""
    chosen = [path for path in paths if path is not None]

    if len({path.resolve() for path in chosen}) < len(chosen):
        raise CipherStitchError("--public needs a path other than the private key's")

    for path in chosen:
        if path.is_symlink() or path.exists():  # the writers never follow a link either
            raise CipherStitchError(f"{path.name} already exists")

        if not path.parent.is_dir():
            raise CipherStitchError(f"Can't save in {path.parent}: there is no such folder")


def _tell(*lines: str) -> None:
    print(*lines, sep="\n", file=sys.stderr)
