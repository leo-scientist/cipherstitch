"""Recipient frames' key encapsulation: the X25519 exchange, DHKEM and the order seed."""

import hashlib
import hmac

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from cipherstitch.recipients import curve25519, kems
from cipherstitch.recipients.kems import Exchange

# RFC 9180, Appendix A.1.1 and A.2.1: DHKEM(X25519, HKDF-SHA256), mode 0 (base).
RFC_9180 = [
    {
        "pkEm": "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
        "skEm": "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
        "pkRm": "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
        "skRm": "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
        "shared_secret": "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc",
    },
    {
        "pkEm": "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
        "skEm": "f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600",
        "pkRm": "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a",
        "skRm": "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb",
        "shared_secret": "0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7",
    },
]
# order_seed of RFC_9180[0]'s exchange. Never regenerate it: hidden data depends on it.
ORDER_SEED = "75664817011156450cb5598554f22c391619d3bb1cf1cf75928332738b7b8d04"


def key(index: int) -> X25519PrivateKey:
    return X25519PrivateKey.from_private_bytes(hashlib.sha256(b"kem %d" % index).digest())


def rfc_exchange(vector: dict[str, str]) -> Exchange:
    ephemeral = X25519PrivateKey.from_private_bytes(bytes.fromhex(vector["skEm"]))
    recipient = X25519PrivateKey.from_private_bytes(bytes.fromhex(vector["skRm"]))
    secret = ephemeral.exchange(recipient.public_key())

    return Exchange(b"", bytes.fromhex(vector["pkEm"]), bytes.fromhex(vector["pkRm"]), secret)


@pytest.mark.parametrize("vector", RFC_9180)
def test_the_vectors_own_keys_match(vector: dict[str, str]) -> None:
    for secret, public in (("skEm", "pkEm"), ("skRm", "pkRm")):
        private = X25519PrivateKey.from_private_bytes(bytes.fromhex(vector[secret]))
        assert private.public_key().public_bytes_raw().hex() == vector[public]


@pytest.mark.parametrize("vector", RFC_9180)
def test_dhkem_matches_rfc_9180(vector: dict[str, str]) -> None:
    assert kems.dhkem_secret(rfc_exchange(vector)).hex() == vector["shared_secret"]


def test_the_order_seed_is_frozen() -> None:
    assert kems.order_seed(rfc_exchange(RFC_9180[0])).hex() == ORDER_SEED


def test_the_order_seed_is_hkdf_sha256_of_the_exchange() -> None:
    """The construction docs/format.md describes, from the standard library alone."""
    exchange = rfc_exchange(RFC_9180[0])
    material = exchange.secret + exchange.ephemeral + exchange.recipient
    prk = hmac.new(bytes(32), material, hashlib.sha256).digest()
    seed = hmac.new(prk, b"cipherstitch recipient order" + bytes([1]), hashlib.sha256).digest()

    assert kems.order_seed(exchange) == seed


def test_both_sides_agree() -> None:
    recipient = key(0)

    for _ in range(20):
        sent = kems.exchange_with(recipient.public_key())
        received = kems.exchange_from(sent.stored, recipient)

        assert received == sent
        assert kems.dhkem_secret(received) == kems.dhkem_secret(sent)
        assert kems.order_seed(received) == kems.order_seed(sent)
        assert curve25519.decode(sent.stored) == sent.ephemeral


def test_every_exchange_is_new() -> None:
    recipient = key(0).public_key()
    sent = [kems.exchange_with(recipient) for _ in range(10)]

    assert len({exchange.stored for exchange in sent}) == 10
    assert len({kems.order_seed(exchange) for exchange in sent}) == 10


def test_another_key_derives_other_secrets() -> None:
    sent = kems.exchange_with(key(0).public_key())
    received = kems.exchange_from(sent.stored, key(1))

    assert received is not None
    assert received.secret != sent.secret
    assert kems.dhkem_secret(received) != kems.dhkem_secret(sent)
    assert kems.order_seed(received) != kems.order_seed(sent)


def test_the_order_seed_differs_from_the_shared_secret() -> None:
    sent = kems.exchange_with(key(0).public_key())

    assert kems.order_seed(sent) != kems.dhkem_secret(sent)


def test_points_of_small_order_give_no_exchange() -> None:
    """A crafted carrier can store the representative of a point of small order: X25519
    refuses its all-zero secret, and that must read as no payload."""
    stored = [bytes(32)]  # r = 0 maps to (0, 0)

    for point in curve25519._TORSION[1:]:
        assert point is not None

        for is_even in (False, True):
            r = curve25519._representative(point[0], is_even=is_even)

            if r is not None:
                stored.append(r.to_bytes(32, "little"))

    assert len(stored) > 2

    for value in stored:
        assert kems.exchange_from(value, key(0)) is None


def test_the_stored_key_is_never_of_small_order() -> None:
    recipient = key(0).public_key()

    for _ in range(20):
        ephemeral = int.from_bytes(kems.exchange_with(recipient).ephemeral, "little")
        assert ephemeral not in curve25519._SMALL_ORDER
