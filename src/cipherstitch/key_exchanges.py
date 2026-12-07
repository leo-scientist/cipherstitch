"""The key exchange of a hide for a public key, as each mode decides it (public-key plan D5,
D6): Standard mode always uses the classical one, with a PQ-ready key through its classical
part. Research mode uses hybrid post-quantum for a PQ-ready key unless classical is chosen,
and refuses it for a classical key. Also the reasons and notes both front ends show, so
that they say the same (docs/user-guide.md#post-quantum-keys)."""

from cipherstitch import container, standard
from cipherstitch.recipients import kems
from cipherstitch.recipients.frame import KeyExchange
from cipherstitch.recipients.keys import Kind, PublicKey
from cipherstitch.sizes import format_size

NAMES = {KeyExchange.CLASSICAL: "classical", KeyExchange.POST_QUANTUM: "hybrid post-quantum"}


def extra_size(key_exchange: KeyExchange) -> int:
    """What a recipient frame with ``key_exchange`` takes beyond a password frame, with a
    cipher that pads nothing: 16 bytes for classical, 1268 for hybrid post-quantum."""
    return container.RECIPIENT_EXTRA_SIZE + key_exchange.kem_size


NEEDS_A_PUBLIC_KEY = "Key exchange applies only to a public key"
CLASSICAL_KEY = "Their public key is classical, so it has no post-quantum part to use"
POST_QUANTUM_UNAVAILABLE = (
    "Post-quantum encryption needs ML-KEM, which this installation's cryptography library "
    "lacks (OpenSSL 3.5 and later have it). Classical keys and key exchange work without it"
)

STANDARD_NOTE = (
    "Their key is PQ-ready, but Standard uses its classical part. Turn Research on to try the "
    "post-quantum part."
)
HYBRID_NOTE = (
    "Uses both parts of their PQ-ready key. "
    f"Adds {format_size(extra_size(KeyExchange.POST_QUANTUM))}, built on IETF drafts."
)
CLASSICAL_PART_NOTE = (
    "Uses only the classical part of their PQ-ready key. "
    f"Adds {format_size(extra_size(KeyExchange.CLASSICAL))}."
)
CLASSICAL_KEY_NOTE = "Their key is classical, so classical it is."


def post_quantum_reason(*, is_research: bool) -> str | None:
    """Why the mode can't use post-quantum keys at all, whatever the key: Standard mode
    leaves them to Research mode, and a cryptography library without ML-KEM can't make
    them."""
    if not is_research:
        return standard.POST_QUANTUM_OFF

    return None if kems.is_mlkem_available() else POST_QUANTUM_UNAVAILABLE


def resolved(
    recipient: PublicKey | None, *, is_research: bool, post_quantum: bool | None
) -> KeyExchange | None:
    """The key exchange of a hide for ``recipient``, none without one. ``post_quantum`` is the
    choice: ``None`` for the mode's default, ``True`` for hybrid post-quantum, ``False`` for
    classical. Standard mode is always classical, and refuses a choice of post-quantum
    (:func:`problem`)."""
    if recipient is None:
        return None

    if not is_research or post_quantum is False:
        return KeyExchange.CLASSICAL

    if post_quantum or recipient.kind is Kind.POST_QUANTUM:
        return KeyExchange.POST_QUANTUM

    return KeyExchange.CLASSICAL


def problem(
    recipient: PublicKey | None, *, is_research: bool, post_quantum: bool | None
) -> str | None:
    """Why the key exchange :func:`resolved` gives can't run: a choice without a public key,
    post-quantum asked for in Standard mode or for a classical key, or without ML-KEM. A
    PQ-ready key in Research mode without ML-KEM is refused too, rather than hidden
    classically behind the user's back: choosing classical hides it."""
    if recipient is None:
        return None if post_quantum is None else NEEDS_A_PUBLIC_KEY

    exchange = resolved(recipient, is_research=is_research, post_quantum=post_quantum)

    if not post_quantum and exchange is not KeyExchange.POST_QUANTUM:
        return None

    if not is_research:
        return standard.POST_QUANTUM_OFF

    if recipient.kind is not Kind.POST_QUANTUM:
        return CLASSICAL_KEY

    return post_quantum_reason(is_research=True)


def note(
    recipient: PublicKey | None, *, is_research: bool, post_quantum: bool | None
) -> str | None:
    """What the front ends say about the key exchange of a hide for ``recipient``: none for
    a classical key in Standard mode, where there is nothing to choose."""
    if recipient is None:
        return None

    is_pq_ready = recipient.kind is Kind.POST_QUANTUM

    if not is_research:
        return STANDARD_NOTE if is_pq_ready else None

    if not is_pq_ready:
        return CLASSICAL_KEY_NOTE

    exchange = resolved(recipient, is_research=True, post_quantum=post_quantum)

    return HYBRID_NOTE if exchange is KeyExchange.POST_QUANTUM else CLASSICAL_PART_NOTE
