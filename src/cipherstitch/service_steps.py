"""The names of the steps the service reports while hiding and revealing. Split from
service.py on 2026-12-04, when it passed 800 lines; the service re-exports these."""

from pathlib import Path, PurePath

from cipherstitch import catalog, container, key_exchanges, methods, service_keys
from cipherstitch.catalog import MethodId, MethodKey
from cipherstitch.container import Step
from cipherstitch.media import image, jpeg, precover
from cipherstitch.params import engine
from cipherstitch.params.settings import STANDARD as STANDARD_SETTINGS
from cipherstitch.params.settings import Settings
from cipherstitch.recipients.frame import KeyExchange
from cipherstitch.recipients.keys import PrivateKey
from cipherstitch.service_types import HideOptions, PrivateKeyFile, ResearchReveal


def compresses_carrier(path: PurePath, method: MethodKey) -> bool:
    """Whether describing or estimating ``path`` for ``method`` first compresses it to JPEG
    (a camera RAW, or a PNG or TIFF for DCT), which can take a few seconds. It happens once
    per version of the file. A RAW falls back to DCT, unless an extension's method takes it."""
    suffix = path.suffix.lower()
    is_raw = suffix in catalog.RAW_EXTENSIONS

    if is_raw and not catalog.is_builtin_method(method):
        embedding = methods.get(method)  # an extension's: only Research mode names one

        return embedding is None or suffix not in embedding.inputs

    return precover.is_precover(path) and (method == MethodId.DCT or is_raw)


def kdf_name(settings: Settings) -> str:
    """The name of what derives the key at ``settings``, as the steps and the password meter
    show it."""
    return engine.kdf_profile(settings).function.label


def hide_step_labels(
    options: HideOptions, output_path: Path, carrier_path: PurePath | None = None
) -> tuple[str, ...]:
    """The steps of hiding, with compressing the carrier first when it is a precover."""
    labels = {
        Step.DERIVE_KEY: f"Deriving key · {kdf_name(options.mode_settings)}",
        Step.ENCRYPT: _encrypting(options),
        Step.EMBED: f"Embedding · {catalog.method(options.method).name}",
    }
    steps = container.hide_steps(encrypted=options.is_encrypted, key_exchange=options.key_exchange)
    compressing = (
        (f"Compressing {carrier_path.name} to JPEG",)
        if carrier_path is not None and compresses_carrier(carrier_path, options.method)
        else ()
    )

    return (*compressing, *(labels[step] for step in steps), _writing_label(output_path))


def reveal_step_labels(
    password: str | None,
    research: ResearchReveal | None = None,
    private_key: PrivateKey | PrivateKeyFile | None = None,
) -> tuple[str, ...]:
    """Standard mode tries every method and cipher. Research mode names the ones it tries.
    A private key file is unlocked first."""
    if research is None:
        labels = {
            Step.LOCATE: "Trying every method",
            Step.DERIVE_KEY: f"Deriving key · {kdf_name(STANDARD_SETTINGS)}",
            Step.DECRYPT: "Decrypting and verifying",
        }
    else:
        labels = {
            Step.LOCATE: f"Extracting · {catalog.method(research.method).name}",
            Step.DERIVE_KEY: f"Deriving key · {kdf_name(research.settings)}",
            Step.DECRYPT: f"Decrypting · {catalog.cipher(research.cipher).name}",
        }

    steps = container.reveal_steps(
        encrypted=bool(password), has_private_key=private_key is not None
    )
    unlocking = (service_keys.UNLOCKING,) if isinstance(private_key, PrivateKeyFile) else ()

    return (*unlocking, *(labels[step] for step in steps))


def _encrypting(options: HideOptions) -> str:
    """``Encrypting · AES-256-GCM``, or for a recipient whose fingerprint starts with those
    groups, ``Encrypting for 4F2A 9C1B… · AES-256-GCM``, with ``hybrid post-quantum`` before
    the cipher when the key exchange is."""
    cipher = catalog.cipher(options.cipher).name

    if options.recipient is None:
        return f"Encrypting · {cipher}"

    recipient = f"Encrypting for {service_keys.short_fingerprint(options.recipient)}"

    if options.key_exchange is KeyExchange.POST_QUANTUM:
        return f"{recipient} · {key_exchanges.NAMES[KeyExchange.POST_QUANTUM]} · {cipher}"

    return f"{recipient} · {cipher}"


_FORMAT_NAMES = {**image.OUTPUT_FORMATS, **jpeg.OUTPUT_FORMATS}


def _writing_label(output_path: Path) -> str:
    suffix = output_path.suffix.lower()

    return f"Writing {_FORMAT_NAMES.get(suffix, suffix[1:].upper())}"
