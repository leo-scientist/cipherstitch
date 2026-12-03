"""What the service takes and returns: hide options, Research reveals, estimates and results.
The service re-exports them, so the front ends use them as ``service.HideOptions`` and so on."""

from dataclasses import dataclass, field
from pathlib import Path

from cipherstitch import catalog, standard
from cipherstitch.catalog import CarrierKind, CipherId, CipherKey, MethodId, MethodKey
from cipherstitch.params.settings import STANDARD as STANDARD_SETTINGS
from cipherstitch.params.settings import Settings


@dataclass(frozen=True, slots=True)
class HideOptions:
    """What to hide with: Standard mode's rules unless ``is_research``. Only Research mode
    reads ``settings``. ``keyfile`` joins the password (keyfiles.py)."""

    carrier: CarrierKind = CarrierKind.IMAGE
    method: MethodKey = MethodId.LSB
    cipher: CipherKey = catalog.DEFAULT_CIPHER
    password: str | None = field(default=None, repr=False)
    is_research: bool = False
    settings: Settings = STANDARD_SETTINGS
    keyfile: Path | None = None

    @property
    def is_encrypted(self) -> bool:
        return self.cipher != CipherId.NONE

    @property
    def mode_settings(self) -> Settings:
        """The settings hiding runs with: Standard's in Standard mode."""
        return self.settings if self.is_research else STANDARD_SETTINGS

    @property
    def min_password_strength(self) -> int:
        """The zxcvbn score an encrypting hide needs: Standard's, or ``crypto.minpw``."""
        if not self.is_research:
            return standard.MIN_PASSWORD_STRENGTH

        return int(self.settings["crypto.minpw"])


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
class RevealResult:
    path: Path
    size: int
    method: MethodKey
    cipher: CipherKey

    @property
    def is_integrity_verified(self) -> bool:
        return self.cipher != CipherId.NONE
