"""What the service takes and returns: hide options, Research reveals, private key files,
estimates and results. The service re-exports them, so the front ends use them as
``service.HideOptions`` and so on."""

from dataclasses import dataclass, field
from pathlib import Path

from cipherstitch import catalog, key_exchanges, standard
from cipherstitch.catalog import CarrierKind, CipherId, CipherKey, MethodId, MethodKey
from cipherstitch.params.settings import STANDARD as STANDARD_SETTINGS
from cipherstitch.params.settings import Settings
from cipherstitch.recipients.frame import KeyExchange
from cipherstitch.recipients.keys import PublicKey


@dataclass(frozen=True, slots=True)
class HideOptions:
    """What to hide with: Standard mode's rules unless ``is_research``. Only Research mode
    reads ``settings``. ``keyfile`` joins the password (keyfiles.py). A ``recipient`` hides for
    that public key instead of a password, with no keyfile, and never without a cipher.
    ``post_quantum`` chooses its key exchange: ``None`` the mode's default, ``True`` hybrid
    post-quantum (Research mode, a PQ-ready key), ``False`` classical."""

    carrier: CarrierKind = CarrierKind.IMAGE
    method: MethodKey = MethodId.LSB
    cipher: CipherKey = catalog.DEFAULT_CIPHER
    password: str | None = field(default=None, repr=False)
    is_research: bool = False
    settings: Settings = STANDARD_SETTINGS
    keyfile: Path | None = None
    recipient: PublicKey | None = None
    post_quantum: bool | None = None

    @property
    def is_encrypted(self) -> bool:
        return self.cipher != CipherId.NONE

    @property
    def key_exchange(self) -> KeyExchange | None:
        """The key exchange of a hide for a ``recipient`` by the mode's rules and
        ``post_quantum`` (key_exchanges.resolved), none with a password or none at all."""
        return key_exchanges.resolved(
            self.recipient, is_research=self.is_research, post_quantum=self.post_quantum
        )

    @property
    def mode_settings(self) -> Settings:
        """The settings hiding runs with: Standard's in Standard mode."""
        return self.settings if self.is_research else STANDARD_SETTINGS

    @property
    def min_password_strength(self) -> int:
        """The zxcvbn score an encrypting hide needs: Standard's, or ``crypto.minpw``."""
        return min_password_strength(self.is_research, self.settings)


def min_password_strength(is_research: bool, settings: Settings) -> int:
    """The zxcvbn score a mode needs of a password, or of a private key's passphrase:
    Standard's, or Research's ``crypto.minpw``."""
    if not is_research:
        return standard.MIN_PASSWORD_STRENGTH

    return int(settings["crypto.minpw"])


@dataclass(frozen=True, slots=True)
class CarrierDetails:
    description: str
    capacity: int | None


@dataclass(frozen=True, slots=True)
class Estimate:
    required: int
    available: int | None
    limit: int | None = None  # the most a Standard payload may take: the advised size
    advised: int | None = None  # the most a payload should take (risks.advised_size)

    @property
    def excess(self) -> int:
        allowed = self.available if self.limit is None else self.limit

        return 0 if allowed is None else max(self.required - allowed, 0)

    @property
    def share(self) -> float | None:
        """The part of the capacity the payload takes; 1.0 is full."""
        return self.required / self.available if self.available else None


@dataclass(frozen=True, slots=True)
class ModeCapacity:
    """What :func:`service.mode_capacity` found: the mode's default method for the carrier,
    and the bytes a payload may take with it."""

    method: MethodKey
    size: int


@dataclass(frozen=True, slots=True)
class ResearchReveal:
    """What Research mode's Reveal tries: only this method and cipher, with these settings.
    Files carry no settings, so they must be the ones that hid the payload."""

    method: MethodKey
    cipher: CipherKey
    settings: Settings = STANDARD_SETTINGS


@dataclass(frozen=True, slots=True)
class PrivateKeyFile:
    """A private key file and its passphrase, which :func:`service.reveal` unlocks as its
    first step. A front end that keeps a key unlocked passes the ``PrivateKey`` instead."""

    path: Path
    passphrase: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class RevealResult:
    path: Path
    size: int
    method: MethodKey
    cipher: CipherKey
    key_exchange: KeyExchange | None = None  # a payload hidden for a public key's

    @property
    def is_integrity_verified(self) -> bool:
        return self.cipher != CipherId.NONE
