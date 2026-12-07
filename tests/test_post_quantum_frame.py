"""Post-quantum recipient frames (docs/format.md#post-quantum-frames): X-Wing, its X25519 part
in the prefix and its ML-KEM ciphertext, Kemeleon-encoded, at the start of the body."""

import hashlib
import os
from collections.abc import Callable
from pathlib import Path
from typing import NoReturn

import numpy as np
import pytest
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cipherstitch import ciphers, container, methods, payload
from cipherstitch.catalog import CipherId, CipherKey, MethodId
from cipherstitch.container import Candidate, Revealed, Step, UnitOrder
from cipherstitch.errors import CapacityError, NoHiddenDataError, NotAvailableError
from cipherstitch.media import audio
from cipherstitch.media.audio import Audio, AudioInfo
from cipherstitch.methods import feistel, trellis
from cipherstitch.payload import HiddenFile
from cipherstitch.recipients import frame, kemeleon, kems, keys
from cipherstitch.recipients.frame import KeyExchange
from cipherstitch.recipients.keys import Kind, PrivateKey

from .conftest import skip_unless_installed, skip_unless_method_installed, use_extensions
from .test_container import RECIPIENT_SEED, VECTOR_FILE, ByteUnits
from .test_kemeleon import _reference_decode
from .test_prefix_sizes import CARRIERS
from .test_recipient_frame import (
    PASSWORD,
    _elligator_u,
    _embedding,
    _hkdf,
    _Memory,
    _small_order_prefixes,
)

FILE = HiddenFile("pq.txt", b"post-quantum " * 3)
KEY = PrivateKey(Kind.POST_QUANTUM, RECIPIENT_SEED)
CLASSICAL_KEY = PrivateKey(Kind.CLASSICAL, RECIPIENT_SEED)  # the same seed's classical key
OTHER_KEY = PrivateKey(Kind.POST_QUANTUM, bytes(range(1, 33)))
POST_QUANTUM = KeyExchange.POST_QUANTUM
KEM_SIZE = 1252
PREFIX_SIZE = 32
STREAM = (Candidate(MethodId.OBJECT_STREAM, UnitOrder.PUBLIC),)
ENCRYPTING = [cipher_id for cipher_id in CipherId if cipher_id != CipherId.NONE]
# Post-quantum frames of VECTOR_FILE for KEY, by the zero-width method, as stored in ByteUnits:
# the 32-byte prefix, then the body in the keyed or the public order. Never regenerate them:
# hidden data depends on them.
POST_QUANTUM_VECTORS = {
    UnitOrder.KEYED: (
        "b1d0de567ce724b2b6ba7fbd9757198c0ba7dc74b9f968da44c2a4320fc301bb44e7565701c7f87b23357080"
        "58b5a0abd2fc03afe9f8a6274732039caa2412b080c3fabaa5f540a09bd5cffb33d23c0a2e8155e0a818c570"
        "e0d99cdf0c4707bd37cdf8e8bdfcf328b54da29f81f1690d2e292dfc6a43ad1f84099230b6e123718d334a48"
        "6c01e90acc68ba1310bf222f4fbc139a21850da88f28f52a3db0ff76760870accb59f9321a02aae6f01b9132"
        "aaaf958558e9422fe890467f87ccf9801f484be9d18a6887e9b6a46e05bc05c42dc9fbb9838c16cd6800fc29"
        "8adaf51f589fcc7d82bedd0f9b0fecbcc9daf9b3a16ef215c613ae13e88c68fc87ed4191a38ea17db0305495"
        "762aaa1ea43defed9b2af60ddb1953e2b1f9f3ddd7232c784d316a28c1ae283fd30b16b3c2d675c8bd175758"
        "80dffa93a25e659b432316f952cc218552b1d6b82eb3d4babcd7654303cb6eb7cc5839eeecc1f14ea4d08904"
        "a9ffe0d5665dadac92ccaa5b0ae7085efd381dbe4a197cbd8744b3f7818dcb40b98b3513fa8567ea6c792711"
        "55c4f5e2fd58136de84dd990a98b567b59cf42ea20005fddcba281d7e29a91ad591de70185695c3dd9998058"
        "89f1f09ad2ff40c7ab1b465158c4c1e50966a9a1b29bf26662419b2f1b2f22b142d01d1fdc2241ac6ad5334a"
        "19436bdbaa42891d41c81abff4e7e82e50fcc5f198ca99ee0d43fd11d6cc675bb64a32591ff111d7011c4c47"
        "e354b1c42fb6fc442ba14a55055b34a6fb7f08145fb4b22a85fba09a45f47d6e1d01fca5c225b8c25d89c8d6"
        "de48b2895644c8a27fa2b22fa041169042db85a9b074276eabb2f9016301081b2baa8c0264e55972d39e6821"
        "0aea8b7ff26edf30d26e75ca2c614542c97525b47cd3dc83afaef15c6de4008c5d0f3f808c124b698242cb6a"
        "b97d8810c3878c0d5ced51ec1e5f334d83d409220083e4bfc16f4a61ebd428c1ce32ec2a3405a33419985dfc"
        "156b646645732018762cc0e4f90aef2fc22dec1e022672bd2d703779a1847a3eab4ab3f17096f2d455418fe5"
        "fcdb8ad808c8ff91a00c3392b2428577ace4b77ee351ffdddb831544e0f722326f7bf05bc1e8cb35b75e8fe4"
        "4100d7989820802137ee08ae10342d19489c7a5690a8fa781be57176232e1bfa4b92a04c5569fac15e431beb"
        "249f4b54a26869e1bcadc8c162bc2c2d6d12852c8cbae35993ab63310d65a01bd8b49389381f614d2b5dfb6f"
        "8c017d5de50ff4d727d9d5a28fb1abe5093203d1e57660107e61bc21a1aadb8099bb05cd9c64061e5a65de8e"
        "b6947b58a021c91b543f981a202452e85ee078174204713daa6e38458fbbe92ddf4e1db995e1e12c8ed9079c"
        "973407d39706aeecd44f168990e3e0e38614286d3ec4a30a18676064f835e78eded9cca9b1ad51317a06393e"
        "689087eaafc7be1436173711a152670facf827c96ae674b163361dcf2a268ddf6e59449d7881b61b262edb41"
        "45175a128cd39eed66b1146f3aeddd95ac687748b06fd453201d58c28df521fa26ed83d77cf95df9c49ff4e1"
        "ec79253633d4e7fe85eff5472d810feb36650e5cdb544b3f40cd1b72b3ab5c39dcd76bf274e4bde53fab4d77"
        "0f11b1fbe772aaa5be5cb2b4c3116f9b61c1a2a569ec79a173203f97c7988a9421df2eba83aa478e094a144b"
        "af6f402e422d0571a5cc65bb6c7b236226e8feaf89e533bf1d3e84845748b523ba7794b8f7d0bc7f0f31550c"
        "1407aaa35bab6b17836d68fee3446ed6074618cb69a77a44431a9b55d8ae5ec5e18bfd169cbb318221f440b8"
        "c2d8954e6f73b967b911a5a6b9b30c7aebe1f380e7777063c85a88c0ebba5e5a9779b09cef92991d2fc3bf66"
        "a9a28df9f62a1d9c0226912905ec36f5850e446af276b38571fdb502f975"
    ),
    UnitOrder.PUBLIC: (
        "152f39ea1fc3f9102935d6bf6b2ffac353f277c92cc608dfeb7c07a77899638cd49f11a0d888e1596f5e8172"
        "260ef8f969daf441bf28cac6a970b95407beebdd2f7a1229adb2093df187eba1a4f5acc0b0dfcabb311ddc9d"
        "3924d6fb5b114180ce5d6210d0a3e07dfc9dd4d091132fdd747572ee7193d71d603202169c0d090480d7e886"
        "417425b1776f182781948726be9fda83e70fcd9fb1ef1ecc014de64cd10015fa18690a76f47633866abd4de7"
        "a2d7294910b85143cec3498edfa198c47c298b02f1385687aa6d9b99dc4bb8f4b5bb64e4e4edaa9c2652a53e"
        "63575acc77490526034a65772ad58dc5278cbb59d098892f48a0c17291c1783423219f97879ffb15e00f54ed"
        "8391b7718c6ab4424cfafd356af89fad8dcffdd7ed6e6d7975ec5ecc846c7159a8e40714475c54ef67baef4d"
        "99261ed3574990fc0948da68f1a39e55ba7341108ab272b8f6ea6ec65575cda58d9ee507cdc97794a840b709"
        "b67c0e59b10c023e45da789b8c0b1deb5638827b8a2a26accddeb69c7f99096fac40a750032d6826c0e25bdd"
        "51c1bba32fbcd5861fcb290b128bae23208caffbaea5c198af8f5c4d1ca44432cb8f49d30251a29ba259a19a"
        "71f69c6838ee66b590a33943de2e07a58781efb6fd98c408128f3a2bd81486bb1cdf2cee59e4ddf0cfe8e3c4"
        "2b751dabad37705cb0883f74a1de3394f1085b5f074a565be20d2f761ac2c8cc9d4a13fbb8e4c0ff1b394235"
        "f23812d149ab7df964faef1e3f312459e23b45992ec6374038b573514c7d040112c8d7aa545de61550752580"
        "93f40087240fda2e2c1c48812f3b26f0cbb4883da1f0dec84f9fb9b05aa9ad0cf3ee719c953a8d9d0b3e7b86"
        "53c9b139f53c678741f97fba0bd113a9973dc5d125ae517ac337071f310b9d696e8e2e652998821c304ef740"
        "d79fe99549db483fd93ee4614b41098315211a18612ce9ecfe32ded940d831d92f715594595e53311f9f9699"
        "d3bbcd53ef753063427cdb42923038b3d71641360fdaf0d15cdc1c68ab7114ae9eff9e4b7c192b5e647825ea"
        "9a7a5b15cc028bb573fb315715d4b0b0cdd97f26e632cc81e222b7f0a93290edc91c5ed38ebdd5a29eb21622"
        "b19dfad3b9409f1abbf6d97905d1439769d5452b20ae3f0c85458f67b57039f152fb024088ff8ca2080367c5"
        "9dc6eea3ae5e9535143d52584ffabaf7d4f70df3b10717e23ad3c044b03d98b6cf618ffe55190f24ba4d1a6b"
        "78e526041786e3d9cbd16e83063555ec21353c68e5a65ce874756c0ed46137efabf04ba93fd17bcd203c5903"
        "7c7b3cd894a659940fd7e67fa356bff109d2e342cd39e3e846a2e710d8559f097e07c88d3ed5836c9c229f06"
        "12eabd1f403a1b1f39ea12cd30ce83521f99aed318f247f4b2d4d4c0723ed3f79ffe0280ba5f573d7486344c"
        "a69f7d79e199641015848ae7e74712aeffef371ea20152c92be2f60b384448afcc191e453a3dfbd5a1467607"
        "d15dec3d4ad53e97490560e93df663043cc18b4dadfa54ac23797d331b6d74d1cdb9cd7f963891e55b64015b"
        "42114a45da399e2eea4d6b2c800fc52643e2729736e6f70bf05cbcb00379f6725a3fce16ae8970e01fd78887"
        "4fc6286464c5a52db0dcc867ccb9e52c147bb773817fcbbbe7f453107b093dea246c9222baf4ab43ed28628a"
        "04700eed201eef1126d5aaf385d8e89decee1d32015825f5bced2da4b79bbed1cfec6ae800b76e8abe9baa74"
        "b333429383a4adab5423f221c95f8638f26dee82f61b14aa51b6393910491c590850627892cfe6516f841166"
        "d9a15e985e4df9e30d5448ff788655004addb23186cee000810959fa0b6353b59c7523fb2e04ca39c39e3083"
        "0eff96732f3fe20ea253899f8dabfcf8e8e350505ff0033d82cae50a19c4"
    ),
}


@pytest.fixture(autouse=True)
def no_install_hints(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without an optional cipher's extra (core-only), a failed reveal names how to install it
    after the message. These tests compare the messages themselves."""
    monkeypatch.setattr(ciphers, "missing_hint", lambda: None)


def _stored(cipher_id: CipherKey = CipherId.AES_GCM, file: HiddenFile = FILE) -> bytes:
    """A post-quantum frame of ``file`` for KEY in a stream channel."""
    return container.hide(
        _Memory(),
        file,
        method=MethodId.OBJECT_STREAM,
        cipher_id=cipher_id,
        order=UnitOrder.PUBLIC,
        recipient=KEY.public_key(),
        key_exchange=POST_QUANTUM,
    )


def _not_found(
    stored: bytes, private_key: PrivateKey | None = KEY, password: str | None = None
) -> str:
    with pytest.raises(NoHiddenDataError) as found:
        container.reveal([(_Memory(stored), STREAM)], password, private_key=private_key)

    return str(found.value)


@pytest.mark.parametrize("order", list(POST_QUANTUM_VECTORS))
def test_the_post_quantum_vectors_stay_readable(order: UnitOrder) -> None:
    channel = ByteUnits(bytes.fromhex(POST_QUANTUM_VECTORS[order]))
    other = UnitOrder.PUBLIC if order is UnitOrder.KEYED else UnitOrder.KEYED
    found = container.reveal([(channel, (Candidate(MethodId.ZERO_WIDTH, order),))], private_key=KEY)

    assert found == Revealed(VECTOR_FILE, MethodId.ZERO_WIDTH, CipherId.AES_GCM, POST_QUANTUM)

    for candidate, key in ((other, KEY), (order, CLASSICAL_KEY), (order, OTHER_KEY)):
        with pytest.raises(NoHiddenDataError):
            container.reveal(
                [(channel, (Candidate(MethodId.ZERO_WIDTH, candidate),))], private_key=key
            )


def _xwing_private_key(seed: bytes) -> tuple[MLKEM768PrivateKey, X25519PrivateKey]:
    """A post-quantum key's X-Wing pair as docs/format.md#recipient-keys derives it."""
    expanded = hashlib.shake_256(_hkdf(seed, b"cipherstitch private key xwing")).digest(96)

    return (
        MLKEM768PrivateKey.from_seed_bytes(expanded[:64]),
        X25519PrivateKey.from_private_bytes(expanded[64:]),
    )


def _documented_exchange(prefix: bytes) -> tuple[bytes, bytes, bytes]:
    """``enc``, the X25519 secret with the X-Wing pair's key, and that key's public key."""
    _mlkem, x25519 = _xwing_private_key(RECIPIENT_SEED)
    enc = _elligator_u(prefix)

    return (
        enc,
        x25519.exchange(X25519PublicKey.from_public_bytes(enc)),
        x25519.public_key().public_bytes_raw(),
    )


def test_the_public_vector_follows_the_documented_key_schedule() -> None:
    """Rebuilt from docs/format.md with the standard library, X25519, ML-KEM and AES-GCM."""
    stored = bytes.fromhex(POST_QUANTUM_VECTORS[UnitOrder.PUBLIC])
    prefix, body = stored[:PREFIX_SIZE], stored[PREFIX_SIZE:]
    mlkem, _x25519 = _xwing_private_key(RECIPIENT_SEED)
    enc, dh, pk_x = _documented_exchange(prefix)
    mlkem_secret = mlkem.decapsulate(_reference_decode(body[:KEM_SIZE]))
    label = bytes([0x5C, 0x2E, 0x2F, 0x2F, 0x5E, 0x5C])
    shared = hashlib.sha3_256(mlkem_secret + dh + enc + pk_x + label).digest()
    master = _hkdf(shared, b"cipherstitch recipient xwing")
    key = AESGCM(_hkdf(master, b"aes-256-gcm"))
    sealed = body[KEM_SIZE:]
    header = key.decrypt(bytes(12), sealed[:23], None)
    record_size = int.from_bytes(header[3:], "big") + 16
    record = key.decrypt((1).to_bytes(12, "big"), sealed[23 : 23 + record_size], None)
    name_size = int.from_bytes(record[:2], "big")

    assert header == bytes([1, 1, 9]) + len(record).to_bytes(4, "big")
    assert record[2 : 2 + name_size].decode() == VECTOR_FILE.name
    assert record[2 + name_size :] == VECTOR_FILE.data


def test_the_keyed_vector_is_in_the_documented_order() -> None:
    """The order seed comes from the X25519 part alone, as a classical frame's does from its
    exchange, but with the X-Wing pair's key."""
    stored = bytes.fromhex(POST_QUANTUM_VECTORS[UnitOrder.KEYED])
    enc, dh, pk_x = _documented_exchange(stored[:PREFIX_SIZE])
    order_seed = _hkdf(dh + enc + pk_x, b"cipherstitch recipient order")
    count = len(stored) - PREFIX_SIZE
    positions = feistel.Permutation(order_seed, count).at(np.arange(count))
    body = bytes(stored[PREFIX_SIZE + position] for position in positions)
    in_sequence = (Candidate(MethodId.ZERO_WIDTH, UnitOrder.PUBLIC),)
    found = container.reveal([(_Memory(stored[:PREFIX_SIZE] + body), in_sequence)], private_key=KEY)

    assert found == Revealed(VECTOR_FILE, MethodId.ZERO_WIDTH, CipherId.AES_GCM, POST_QUANTUM)


def _long_noise(path: Path) -> None:
    """Audio LSB needs more than the shared noise cover for a post-quantum frame."""
    rng = np.random.default_rng(seed=6)
    samples = rng.integers(-(1 << 15), 1 << 15, size=(24000, 2), dtype=np.int32)
    audio.write(path, Audio(AudioInfo(24000, 2, 24000, 16), samples))


COVERS: dict[MethodId, tuple[str, Callable[[Path], None]]] = {
    **{
        method: CARRIERS[method]
        for method in (MethodId.LSB, MethodId.DCT, MethodId.LSB_REPLACEMENT)
    },
    MethodId.AUDIO_LSB: ("cover.wav", _long_noise),
    **{
        method: CARRIERS[method]
        for method in (MethodId.ZERO_WIDTH, MethodId.OBJECT_STREAM, MethodId.WHITESPACE)
    },
}
CASES = [
    (method, candidate.order) for method in COVERS for candidate in _embedding(method).candidates()
]


@pytest.mark.parametrize(
    ("method", "order"), CASES, ids=[f"{method}-{order}" for method, order in CASES]
)
def test_a_post_quantum_frame_round_trips_through_real_carriers(
    tmp_path: Path, method: MethodId, order: UnitOrder
) -> None:
    skip_unless_method_installed(method)
    embedding = _embedding(method)
    name, write_cover = COVERS[method]
    cover = tmp_path / name
    write_cover(cover)
    output = tmp_path / f"embedded{embedding.output_suffixes(cover)[0]}"
    container.hide(
        embedding.open(cover, methods.STANDARD),
        FILE,
        method=method,
        cipher_id=CipherId.AES_GCM,
        order=embedding.body_order(order, encrypted=True),
        recipient=KEY.public_key(),
        key_exchange=POST_QUANTUM,
    ).save(output)
    groups = [(embedding.open(output, methods.STANDARD), embedding.candidates())]

    assert container.reveal(groups, private_key=KEY) == Revealed(
        FILE, method, CipherId.AES_GCM, POST_QUANTUM
    )

    for password, private_key in ((None, CLASSICAL_KEY), (None, OTHER_KEY), (PASSWORD, None)):
        with pytest.raises(NoHiddenDataError, match=f"^{payload.NOT_FOUND_MESSAGE}$"):
            container.reveal(groups, password, private_key=private_key)


@pytest.mark.parametrize("cipher_id", ENCRYPTING)
@pytest.mark.parametrize("order", [UnitOrder.KEYED, UnitOrder.PUBLIC, UnitOrder.SEQUENTIAL])
def test_every_cipher_and_order_reveals(cipher_id: CipherId, order: UnitOrder) -> None:
    skip_unless_installed(cipher_id)
    cipher = ciphers.get(cipher_id)
    record = payload.pack_record(FILE)
    size = PREFIX_SIZE + KEM_SIZE + cipher.sealed_size(7) + cipher.sealed_size(len(record))
    stored = container.hide(
        ByteUnits(os.urandom(size + 64)),
        FILE,
        method=MethodId.ZERO_WIDTH,
        cipher_id=cipher_id,
        order=order,
        recipient=KEY.public_key(),
        key_exchange=POST_QUANTUM,
    )
    every = tuple(Candidate(MethodId.ZERO_WIDTH, each) for each in UnitOrder)

    assert container.reveal([(ByteUnits(stored), every)], private_key=KEY) == Revealed(
        FILE, MethodId.ZERO_WIDTH, cipher_id, POST_QUANTUM
    )


def test_each_hide_draws_a_fresh_encapsulation() -> None:
    first, second = _stored(), _stored()
    end = PREFIX_SIZE + KEM_SIZE

    assert first[:PREFIX_SIZE] != second[:PREFIX_SIZE]
    assert first[PREFIX_SIZE:end] != second[PREFIX_SIZE:end]
    assert FILE.name.encode() not in first


def test_a_post_quantum_key_opens_a_classical_frame_too() -> None:
    """Hidden for its classical part, as Standard does: the classical frame's X25519 key."""
    stored = container.hide(
        _Memory(),
        FILE,
        method=MethodId.OBJECT_STREAM,
        cipher_id=CipherId.AES_GCM,
        order=UnitOrder.PUBLIC,
        recipient=KEY.public_key(),
    )
    groups = [(_Memory(stored), STREAM)]

    assert container.reveal(groups, private_key=KEY).key_exchange is KeyExchange.CLASSICAL
    assert container.reveal(groups, private_key=CLASSICAL_KEY).key_exchange is KeyExchange.CLASSICAL
    assert _not_found(stored, OTHER_KEY) == payload.NOT_FOUND_MESSAGE


def test_a_classical_key_takes_no_post_quantum_frame() -> None:
    steps: list[Step] = []

    with pytest.raises(NotAvailableError, match=f"^{keys.NO_POST_QUANTUM_PART}$"):
        container.hide(
            _Memory(),
            FILE,
            method=MethodId.OBJECT_STREAM,
            cipher_id=CipherId.AES_GCM,
            order=UnitOrder.PUBLIC,
            on_step=steps.append,
            recipient=CLASSICAL_KEY.public_key(),
            key_exchange=POST_QUANTUM,
        )

    assert steps == []


def test_a_failed_encoding_encapsulates_again(monkeypatch: pytest.MonkeyPatch) -> None:
    """The ML-KEM part only: the exchange, and so the prefix, stay. The first two tries fail
    here; later ones are the real encoder's, which fails about one time in four itself, so
    only the relations between the counts are fixed."""
    encode = kemeleon.encode_ciphertext
    encapsulate = kems.xwing_encapsulate
    exchanges: list[kems.Exchange] = []
    tries: list[bytes] = []

    def failing(ciphertext: bytes) -> bytes | None:
        tries.append(ciphertext)

        return None if len(tries) <= 2 else encode(ciphertext)

    def counted(key: kems.XWingPublicKey, exchange: kems.Exchange) -> tuple[bytes, bytes]:
        exchanges.append(exchange)

        return encapsulate(key, exchange)

    monkeypatch.setattr(kemeleon, "encode_ciphertext", failing)
    monkeypatch.setattr(kems, "xwing_encapsulate", counted)
    stored = _stored()

    assert len(tries) >= 3
    assert len(set(tries)) == len(tries)  # a new ciphertext each time
    assert len(exchanges) == len(tries)
    assert len(set(exchanges)) == 1
    assert exchanges[0].stored == stored[:PREFIX_SIZE]
    assert container.reveal([(_Memory(stored), STREAM)], private_key=KEY).file == FILE


def test_other_keys_and_passwords_never_take_the_post_quantum_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No extra cost for a classical key or a password: nothing post-quantum runs."""
    stored = _stored()

    def refuse(*_args: object) -> NoReturn:
        raise AssertionError("the post-quantum path ran")

    monkeypatch.setattr(frame, "post_quantum_from_prefix", refuse)
    monkeypatch.setattr(kemeleon, "decode_ciphertext", refuse)
    monkeypatch.setattr(kems, "xwing_decapsulate", refuse)

    assert _not_found(stored, CLASSICAL_KEY) == payload.NOT_FOUND_MESSAGE
    assert _not_found(stored, None, PASSWORD) == payload.NOT_FOUND_MESSAGE


def test_the_steps_are_the_ones_announced() -> None:
    hidden: list[Step] = []
    revealed: list[Step] = []
    stored = container.hide(
        _Memory(),
        FILE,
        method=MethodId.OBJECT_STREAM,
        cipher_id=CipherId.AES_GCM,
        order=UnitOrder.PUBLIC,
        on_step=hidden.append,
        recipient=KEY.public_key(),
        key_exchange=POST_QUANTUM,
    )
    container.reveal([(_Memory(stored), STREAM)], None, revealed.append, private_key=KEY)

    assert tuple(hidden) == container.hide_steps(encrypted=True, key_exchange=POST_QUANTUM)
    assert tuple(revealed) == container.reveal_steps(encrypted=False, has_private_key=True)


def test_research_tries_only_its_cipher() -> None:
    groups = [(_Memory(_stored()), STREAM)]

    assert container.reveal(groups, cipher_id=CipherId.AES_GCM, private_key=KEY).file == FILE

    for cipher_id in (CipherId.CHACHA20, CipherId.NONE):
        with pytest.raises(NoHiddenDataError):
            container.reveal(groups, cipher_id=cipher_id, private_key=KEY)


def test_an_extension_cipher_seals_a_post_quantum_frame(monkeypatch: pytest.MonkeyPatch) -> None:
    use_extensions(monkeypatch, "working")
    groups = [(_Memory(_stored(cipher_id="chacha-copy")), STREAM)]
    revealed = container.reveal(groups, cipher_id="chacha-copy", private_key=KEY)

    assert revealed == Revealed(FILE, MethodId.OBJECT_STREAM, "chacha-copy", POST_QUANTUM)


def test_a_prefix_that_gives_no_exchange_is_no_payload() -> None:
    body = _stored()[PREFIX_SIZE:]

    for prefix in _small_order_prefixes():
        assert frame.post_quantum_from_prefix(prefix, KEY.xwing()) is None
        assert _not_found(prefix + body) == payload.NOT_FOUND_MESSAGE


@pytest.mark.parametrize(
    "kem",
    [bytes(KEM_SIZE), bytes([0xFF]) * KEM_SIZE, os.urandom(KEM_SIZE)],
    ids=["zeros", "ones", "noise"],
)
def test_any_kem_bytes_are_no_payload(kem: bytes) -> None:
    """Kemeleon decodes them, and ML-KEM's implicit rejection gives a secret nobody shares."""
    stored = _stored()
    changed = stored[:PREFIX_SIZE] + kem + stored[PREFIX_SIZE + KEM_SIZE :]

    assert _not_found(changed) == payload.NOT_FOUND_MESSAGE


@pytest.mark.parametrize(
    "position", [PREFIX_SIZE, PREFIX_SIZE + 600, PREFIX_SIZE + KEM_SIZE - 1, -1]
)
def test_a_changed_byte_is_no_payload(position: int) -> None:
    stored = bytearray(_stored())
    stored[position] ^= 0x01

    assert _not_found(bytes(stored)) == payload.NOT_FOUND_MESSAGE


def test_the_kems_top_six_bits_are_padding() -> None:
    """As the representative's top two bits: random when written, ignored when read."""
    stored = bytearray(_stored())
    stored[PREFIX_SIZE] ^= 0xFC

    assert container.reveal([(_Memory(bytes(stored)), STREAM)], private_key=KEY).file == FILE


@pytest.mark.parametrize(
    "stored",
    [b"", os.urandom(31), os.urandom(200), os.urandom(KEM_SIZE + 40), os.urandom(3000)],
    ids=["empty", "shorter-than-the-prefix", "no-room-for-the-kem", "no-room", "noise"],
)
def test_short_or_random_carriers_are_no_payload(stored: bytes) -> None:
    assert _not_found(stored) == payload.NOT_FOUND_MESSAGE


def test_a_frame_cut_inside_its_kem_is_no_payload() -> None:
    assert _not_found(_stored()[: PREFIX_SIZE + 1000]) == payload.NOT_FOUND_MESSAGE


@pytest.mark.parametrize("cipher_id", ENCRYPTING)
def test_a_post_quantum_frame_that_lost_its_end_is_truncated(cipher_id: CipherId) -> None:
    skip_unless_installed(cipher_id)
    stored = _stored(cipher_id, HiddenFile("pq.txt", b"post-quantum " * 30))
    header_size = ciphers.get(cipher_id).sealed_size(7)
    left = stored[: PREFIX_SIZE + KEM_SIZE + header_size + 30]

    with pytest.raises(NoHiddenDataError, match=r"^Hidden data is truncated$"):
        container.reveal([(_Memory(left), STREAM)], cipher_id=cipher_id, private_key=KEY)


def test_without_ml_kem_a_post_quantum_key_still_works_classically(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """D5 on a build without ML-KEM: a post-quantum key's text reads, a classical frame for it
    hides and reveals, and only a post-quantum hide, or a reveal that would need one, fails."""
    public_text = KEY.public_key().text
    post_quantum = _stored()
    monkeypatch.setattr(backend, "mlkem_supported", lambda: False)
    recipient = keys.parse_public_key(public_text)
    steps: list[Step] = []
    classical = container.hide(
        _Memory(),
        FILE,
        method=MethodId.OBJECT_STREAM,
        cipher_id=CipherId.AES_GCM,
        order=UnitOrder.PUBLIC,
        recipient=recipient,
    )

    with pytest.raises(NotAvailableError, match=f"^{kems.MLKEM_UNAVAILABLE}$"):
        container.hide(
            _Memory(),
            FILE,
            method=MethodId.OBJECT_STREAM,
            cipher_id=CipherId.AES_GCM,
            order=UnitOrder.PUBLIC,
            on_step=steps.append,
            recipient=recipient,
            key_exchange=POST_QUANTUM,
        )

    assert steps == []
    assert container.reveal([(_Memory(classical), STREAM)], private_key=KEY).file == FILE
    assert container.reveal([(_Memory(classical), STREAM)], private_key=CLASSICAL_KEY).file == FILE
    assert _not_found(post_quantum, CLASSICAL_KEY) == payload.NOT_FOUND_MESSAGE

    with pytest.raises(NotAvailableError, match=f"^{kems.MLKEM_UNAVAILABLE}$"):
        container.reveal([(_Memory(post_quantum), STREAM)], private_key=KEY)


# A trellis, a slot and a stream channel, and the method each one hides with.
KINDS = {"trellis": MethodId.LSB, "slots": MethodId.ZERO_WIDTH, "stream": MethodId.OBJECT_STREAM}


def _channel(tmp_path: Path, kind: str) -> container.Channel[object]:
    if kind == "stream":
        return _Memory()

    cover_name, write_cover = CARRIERS[KINDS[kind]]
    cover = tmp_path / cover_name
    write_cover(cover)

    return _embedding(KINDS[kind]).open(cover, methods.STANDARD)


@pytest.mark.parametrize("cipher_id", [CipherId.AES_GCM, CipherId.AES_CBC_HMAC])
def test_a_post_quantum_frame_takes_the_kem_more_on_every_channel(
    tmp_path: Path, cipher_id: CipherId
) -> None:
    """Exactly with a cipher that pads nothing; a padded record may need up to a block less
    or more, since 1252 bytes are not whole 16-byte blocks."""
    for kind in KINDS:
        channel = _channel(tmp_path, kind)
        classical = container.framing_size(channel, FILE.name, cipher_id, KeyExchange.CLASSICAL)
        post_quantum = container.framing_size(channel, FILE.name, cipher_id, POST_QUANTUM)

        if cipher_id == CipherId.AES_GCM:
            assert post_quantum == classical + KEM_SIZE, kind
        else:
            assert abs(post_quantum - classical - KEM_SIZE) < 16, kind

    assert POST_QUANTUM.kem_size == KEM_SIZE


@pytest.mark.parametrize("size", [20, 400, 1300, 1400, 4096])
def test_the_kem_counts_when_little_or_nothing_fits_too(size: int) -> None:
    channel = _Memory(limit=size)
    classical = container.framing_size(channel, FILE.name, CipherId.AES_GCM, KeyExchange.CLASSICAL)
    post_quantum = container.framing_size(channel, FILE.name, CipherId.AES_GCM, POST_QUANTUM)

    assert post_quantum == classical + KEM_SIZE


@pytest.mark.parametrize("kind", list(KINDS))
def test_max_data_size_is_exact_for_a_post_quantum_frame(tmp_path: Path, kind: str) -> None:
    channel = _channel(tmp_path, kind)
    limit = container.max_data_size(channel, FILE.name, CipherId.AES_GCM, POST_QUANTUM)

    def hide(size: int) -> object:
        return container.hide(
            channel,
            HiddenFile(FILE.name, bytes(size)),
            method=KINDS[kind],
            cipher_id=CipherId.AES_GCM,
            order=UnitOrder.KEYED,
            recipient=KEY.public_key(),
            key_exchange=POST_QUANTUM,
        )

    hide(limit)

    with pytest.raises(
        CapacityError, match=r"^Payload is \d+ bytes, this carrier holds at most \d+$"
    ):
        hide(limit + 1)


def test_a_carrier_too_small_counts_the_kem_in_its_message() -> None:
    with pytest.raises(
        CapacityError, match=r"^Payload is 1338 bytes, this carrier holds at most 968$"
    ):
        container.hide(
            _Memory(limit=1000),
            FILE,
            method=MethodId.OBJECT_STREAM,
            cipher_id=CipherId.AES_GCM,
            order=UnitOrder.PUBLIC,
            recipient=KEY.public_key(),
            key_exchange=POST_QUANTUM,
        )


def test_a_trellis_tail_is_decoded_once_per_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The ML-KEM ciphertext and the sealed header lie past the head: the KEM read, each
    cipher's header read and the record read share one decoding."""
    cover_name, write_cover = CARRIERS[MethodId.LSB]
    cover = tmp_path / cover_name
    write_cover(cover)
    embedded = container.hide(
        _embedding(MethodId.LSB).open(cover, methods.STANDARD),
        FILE,
        method=MethodId.LSB,
        cipher_id=CipherId.AES_GCM,
        order=UnitOrder.KEYED,
        recipient=KEY.public_key(),
        key_exchange=POST_QUANTUM,
    )
    output = tmp_path / "embedded.png"
    embedded.save(output)
    decoded: list[int] = []
    tail_values = trellis.Units.tail_values

    def counted(units: trellis.Units, order: trellis.StreamOrder, span: int) -> trellis.Values:
        decoded.append(span)

        return tail_values(units, order, span)

    monkeypatch.setattr(trellis.Units, "tail_values", counted)
    groups = [
        (
            _embedding(MethodId.LSB).open(output, methods.STANDARD),
            _embedding(MethodId.LSB).candidates(),
        )
    ]

    assert container.reveal(groups, private_key=KEY).key_exchange is POST_QUANTUM
    assert len(decoded) == 1
