"""X-Wing (draft-connolly-cfrg-xwing-kem-11) over cryptography's ML-KEM-768 and X25519: the
draft's key generation and decapsulation vectors, its combiner, and encapsulation with an
X25519 part whose ephemeral key is stored as an Elligator 2 representative."""

import hashlib

import pytest
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from cipherstitch.errors import NotAvailableError
from cipherstitch.recipients import curve25519, kems
from cipherstitch.recipients.kems import Exchange

# Appendix C of draft-connolly-cfrg-xwing-kem-11: the seed (sk), a digest of the 1216-byte
# public key pk with its X25519 part, the encapsulation seed, the ciphertext and the secret.
XWING_VECTORS = [
    {
        "seed": "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
        "pk_sha256": "2e816deebcd76c5c80d0cd2d174478871658e8e2ff42bc9d4a6e486372e856bb",
        "pk_x": "859edb06eff389b27dce59844570216223593d4ba32d9abac8cd049040ef6534",
        "eseed": (
            "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d26016"
            "9afa2f75ab916a58d974918835d25e6a435085b2"
        ),
        "ct": (
            "b83aa828d4d62b9a83ceffe1d3d3bb1ef31264643c070c5798927e41fb07914a273f8f96e7826cd5375a283d"
            "7da885304c5de0516a0f0654243dc5b97f8bfeb831f68251219aabdd723bc6512041acbaef8af44265524942"
            "b902e68ffd23221cda70b1b55d776a92d1143ea3a0c475f63ee6890157c7116dae3f62bf72f60acd2bb8cc31"
            "ce2ba0de364f52b8ed38c79d719715963a5dd3842d8e8b43ab704e4759b5327bf027c63c8fa857c4908d5a8a"
            "7b88ac7f2be394d93c3706ddd4e698cc6ce370101f4d0213254238b4a2e8821b6e414a1cf20f6c1244b69904"
            "6f5a01caa0a1a55516300b40d2048c77cc73afba79afeea9d2c0118bdf2adb8870dc328c5516cc45b1a20581"
            "41039e2c90a110a9e16b318dfb53bd49a126d6b73f215787517b8917cc01cabd107d06859854ee8b4f9861c2"
            "26d3764c87339ab16c3667d2f49384e55456dd40414b70a6af841585f4c90c68725d57704ee8ee7ce6e2f9be"
            "582dbee985e038ffc346ebfb4e22158b6c84374a9ab4a44e1f91de5aac5197f89bc5e5442f51f9a5937b102b"
            "a3beaebf6e1c58380a4a5fedce4a4e5026f88f528f59ffd2db41752b3a3d90efabe463899b7d40870c530c88"
            "41e8712b733668ed033adbfafb2d49d37a44d4064e5863eb0af0a08d47b3cc888373bc05f7a33b841bc2587c"
            "57eb69554e8a3767b7506917b6b70498727f16eac1a36ec8d8cfaf751549f2277db277e8a55a9a5106b23a02"
            "06b4721fa9b3048552c5bd5b594d6e247f38c18c591aea7f56249c72ce7b117afcc3a8621582f9cf71787e18"
            "3dee09367976e98409ad9217a497df888042384d7707a6b78f5f7fb8409e3b535175373461b776002d799cba"
            "d62860be70573ecbe13b246e0da7e93a52168e0fb6a9756b895ef7f0147a0dc81bfa644b088a9228160c0f9a"
            "cf1379a2941cd28c06ebc80e44e17aa2f8177010afd78a97ce0868d1629ebb294c5151812c583daeb8868522"
            "0f4da9118112e07041fcc24d5564a99fdbde28869fe0722387d7a9a4d16e1cc8555917e09944aa5ebaaaec2c"
            "f62693afad42a3f518fce67d273cc6c9fb5472b380e8573ec7de06a3ba2fd5f931d725b493026cb0acbd3fe6"
            "2d00e4c790d965d7a03a3c0b4222ba8c2a9a16e2ac658f572ae0e746eafc4feba023576f08942278a041fb82"
            "a70a595d5bacbf297ce2029898a71e5c3b0d1c6228b485b1ade509b35fbca7eca97b2132e7cb6bc465375146"
            "b7dceac969308ac0c2ac89e7863eb8943015b24314cafb9c7c0e85fe543d56658c213632599efabfc1ec49dd"
            "8c88547bb2cc40c9d38cbd3099b4547840560531d0188cd1e9c23a0ebee0a03d5577d66b1d2bcb4baaf21cc7"
            "fef1e03806ca96299df0dfbc56e1b2b43e4fc20c37f834c4af62127e7dae86c3c25a2f696ac8b589dec71d59"
            "5bfbe94b5ed4bc07d800b330796fda89edb77be0294136139354eb8cd37591578f9c600dd9be8ec6219fdd50"
            "7adf3397ed4d68707b8d13b24ce4cd8fb22851bfe9d632407f31ed6f7cb1600de56f17576740ce2a32fc5145"
            "030145cfb97e63e0e41d354274a079d3e6fb2e15"
        ),
        "ss": "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384",
    },
    {
        "seed": "badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea",
        "pk_sha256": "c42ba5f8430d7d2c83739338203819f090e8303ce9c8b02107c272bfa5376916",
        "pk_x": "9f7ed34bcbb48fd4c562a576549f85b528c953926d96ea8a160b8843f1c89c62",
        "eseed": (
            "17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdefaee7eef47cb0fca9767be1fd"
            "a69419dfb927e9df07348b196691abaeb580b32d"
        ),
        "ct": (
            "c93beb22326705699bbc3d1d0aa6339be7a405debe61a7c337e1a91453c097a6f77c130639d1aaeb193175f1"
            "a987aa1fd789a63c9cd487ebd6965f5d8389c8d7c8cfacbba4b44d2fbe0ae84de9e96fb11215d9b76acd5188"
            "7b752329c1a3e0468ccc49392c1e0f1aad61a73c10831e60a9798cb2e7ec07596b5803db3e243ecbb94166fe"
            "ade0c9197378700f8eb65a43502bbac4605992e2de2b906ab30ba401d7e1ff3c98f42cfc4b30b974d3316f33"
            "1461ac05f43e0db7b41d3da702a4f567b6ee7295199c7be92f6b4a47e7307d34278e03c872fb48647c446a64"
            "a3937dccd7c6d8de4d34b9dea45a0b065ef15b9e94d1b6df6dca7174d9bc9d14c6225e3a78a58785c3fe4e2f"
            "e6a0706f3365389e4258fbb61ecf1a1957715982b3f1844424e03acd83da7eee50573f6cd3ff396841e9a00a"
            "d679da92274129da277833d0524674feea09a98d25b888616f338412d8e65e151e65736c8c6fb448c9260fa2"
            "0e7b2712148bcd3a0853865f50c1fc9e4f201aee3757120e034fd509d954b7a749ff776561382c4cb64cebcb"
            "b6aa82d04cd5c2b40395ecaf231bde8334ecfd955d09efa8c6e7935b1cb0298fb8b6740be4593360eed5f129"
            "d59d98822a6cea37c57674e919e84d6b90f695fca58e7d29092bd70f7c97c6dfb021b9f87216a6271d8b144a"
            "364d03b6bf084f972dc59800b14a2c008bbd0992b5b82801020978f2bdddb3ca3367d876cffb3548dab695a2"
            "9882cae2eb5ba7c847c3c71bd0150fa9c33aac8e6240e0c269b8e295ddb7b77e9c17bd310be65e28c0802136"
            "d086777be5652d6f1ac879d3263e9c712d1af736eac048fe848a577d6afaea1428dc71db8c430edd7b584ae6"
            "e6aeaf7257aff0fd8fe25c30840e30ccfa1d95118ef0f6657367e9070f3d97a2e9a7bae19957bd707b00e31b"
            "6b0ebb9d7df4bd22e44c060830a194b5b8288353255b52954ff5905ab2b126d9aa049e44599368c27d6cb033"
            "eae5182c2e1504ee4e3745f51488997b8f958f0209064f6f44a7e4de5226d5594d1ad9b42ac59a2d100a2f19"
            "0df873a2e141552f33c923b4c927e8747c6f830c441a8bd3c5b371f6b3ab8103ebcfb18543aefc1beb6f776b"
            "bfd5344779f4aa23daaf395f69ec31dc046b491f0e5cc9c651dfc306bd8f2105be7bc7a4f4e21957f87278c7"
            "71528a8740a92e2daefa76a3525f1fae17ec4362a2700988001d860011d6ca3a95f79a0205bcf634cef373a8"
            "ea273ff0f4250eb8617d0fb92102a6aa09cf0c3ee2cad1ad96438c8e4dfd6ee0fcc85833c3103dd6c1600cd3"
            "05bc2df4cda89b55ca237a3f9c3f82390074ff30825fc750130ebaf13d0cf7556d2c52a98a4bad39ca5d44aa"
            "adeaef775c695e64d06e966acfcd552a14e2df6c63ae541f0fa88fc48263089685704506a21a03856ce65d4f"
            "06d54f3157eeabd62491cb4ac7bf029e79f9fbd4c77e2a3588790c710e611da8b2040c76a61507a8020758dc"
            "c30894ad018fef98e401cc54106e20d94bd544a8f0e1fd0500342d123f618aa8c91bdf6e0e03200693c9651e"
            "469aee6f91c98bea4127ae66312f4ae3ea155b67"
        ),
        "ss": "f2e86241c64d60f6649fbc6c5b7d17180b780a3f34355e64a85749949c45f150",
    },
    {
        "seed": "ef58538b8d23f87732ea63b02b4fa0f4873360e2841928cd60dd4cee8cc0d4c9",
        "pk_sha256": "6b080d6b84f095342092fa7a22423e58bd681397ad0ef00eac92bd254db4fa95",
        "pk_x": "d31ae3cbc1c013747dfee80fb35b5299f555dcc2b787ea4f6f16ffdf66952461",
        "eseed": (
            "22a96188d032675c8ac850933c7aff1533b94c834adbb69c6115bad4692d8619f90b0cdf8a7b9c264029ac18"
            "5b70b83f2801f2f4b3f70c593ea3aeeb613a7f1b"
        ),
        "ct": (
            "0d2e38cbf17a2e2e4e0c87a94ca1e7701ae1552e02509b3b00f9c82c39e3fd435b05b91275f47abc9f102142"
            "9a26a346598cd6cd9efdc8adc1dbc35036d0290bf89733c835309202232f9bf652ea82f3d49280d6e8a3bd31"
            "35fb883445ab5b074d949c5350c7c7d6ac59905bdbfce6639da8a9d4b390ecc1dd05522d2956f2d37a055939"
            "96e5cb3fd8d5a9eb52417732e1ebf545588713b4760227115aab7ada178dadbca583b26cfedba2888a0c95b9"
            "50bf07f750d7aa8103798aa3470a042c0105c6a037de2f9ebc396021b2ba2c16aba696fbac3454dc8e053b8f"
            "a55edd45215eeb57a1eab9106fb426b375a9b9e5c3419efc7610977e72640f9fd1b2ec337de33c35e5a7581b"
            "2aae4d8ee86d2e0ebf82a1350714de50d2d788687878a19644ae4e3175e8d59dc90171b3badeff65aeaf600e"
            "5e5483a3595fdeb40cbafcbd040c29a2f6900533ae999d24f54dfcef748c30313ca447cdddfa57ad78eaa890"
            "e90f3f7bf8d116968a5713cc75fd0408f36364fa265c5617039304eaeac4cbee6fc49b9fe2276768cdbec2d7"
            "3a507b543cc028dc1b154b7c2b0412254c466a94a8d6ea3a47e1743469bd45c08f54cf965884be3696e96174"
            "1ede16e3b1bc4feb93faaef31d911dc0cb3fa90bcda991959a9d2cbc817a5564c5c01177a59e9577589ea344"
            "d60cf5b0aa39f31863febd54603ca87ad2363c766642a3f52557bcd9e4c05a87665842ba336b83156a677030"
            "f0bad531a8387a1486a599caa748fcea7bdc1eb63f3cdb97173551ab7c1c36b69acbbdb2ff7a1e7bc7043963"
            "2ddc67b97f3da1f59b3c1588515957cb8a2f86ab635ce0a78b7cdf24eac3445e8fc8b79ba04da9e903f49a7d"
            "912c197a84b4cfabc779b97d24788419bcf58035db99717edb9fd1c1df8c4005f700eabba528ddfcbaeda6dd"
            "30754f795948a34c9319ab653524b19931c7900c4167988af52292fe902e746b524d20ceffb4339e8f5535f4"
            "1cf35f0f8ea8b4a7b949c5d2381116b146e9b913a83a3fa1c65ff9468c835fe4114554a6c66a80e1c9a6bb06"
            "4b380be3c95e5595ec979bf1c85aa938938e3f10e72b0c87811969e8ab0d83de0b0604c4016ac3a015e19514"
            "089271bdc6ebf2ec56fab6018e44de749b4c36cc235e370da8466dbdc253542a2d704eb3316fd70d5d238cb7"
            "eaaf05966d973f62c7ef43b9a806f4ed213ac8099ea15d61a902444160883f6bf441a3e1469945c9b79489ea"
            "18390f1ebc83caca10bdb8f2429877b52bd44c94a228ef91c392ef5398c5c83982701318ccedab92f7a279c4"
            "fddebaa7fe5e986c48b7d8135b3fe4cd15be2004ce73ff86b1e55f8ecd6ba5b8114315f8e716ef3ab0a64564"
            "a4644651166ebd68b1f783e2e443dbccadfe189368647629f1a12215840b7f1d026de2f665c2eb023ff51a6d"
            "f160912811ee03444ae4227fb941dc9ec4f31b445006fd384de5e60e0a5061b50cb1202f863090fc05eb814e"
            "2d42a03586c0b56f533847ac7b8184ce9690bc8dece32a88ca934f541d4cc520fa64de6b6e1c3c8e03db5971"
            "a445992227c825590688d203523f527161137334"
        ),
        "ss": "953f7f4e8c5b5049bdc771d1dffada0dd961477d1a2ae0988baa7ea6898d893f",
    },
]
MLKEM_CIPHERTEXT_SIZE = 1088
LABEL = bytes.fromhex("5c2e2f2f5e5c")


def _x25519_part(key: kems.XWingPrivateKey, ciphertext: bytes) -> Exchange:
    """The X25519 part of a draft vector's ciphertext, as a reader's exchange."""
    ct_x = ciphertext[MLKEM_CIPHERTEXT_SIZE:]
    secret = key.x25519.exchange(X25519PublicKey.from_public_bytes(ct_x))

    return Exchange(b"", ct_x, key.x25519.public_key().public_bytes_raw(), secret)


@pytest.mark.parametrize("vector", XWING_VECTORS)
def test_key_generation_matches_the_draft(vector: dict[str, str]) -> None:
    """``from_seed_bytes(d ‖ z)`` is FIPS 203's KeyGen_internal(d, z), which X-Wing's
    expandDecapsulationKey calls."""
    key = kems.xwing_private_key(bytes.fromhex(vector["seed"]))
    public = key.public_key().public_bytes()

    assert len(public) == kems.XWING_PUBLIC_KEY_SIZE == 1216
    assert hashlib.sha256(public).hexdigest() == vector["pk_sha256"]
    assert public[kems.MLKEM_PUBLIC_KEY_SIZE :].hex() == vector["pk_x"]


@pytest.mark.parametrize("vector", XWING_VECTORS)
def test_decapsulation_matches_the_draft(vector: dict[str, str]) -> None:
    key = kems.xwing_private_key(bytes.fromhex(vector["seed"]))
    ciphertext = bytes.fromhex(vector["ct"])
    exchange = _x25519_part(key, ciphertext)
    secret = kems.xwing_decapsulate(key, ciphertext[:MLKEM_CIPHERTEXT_SIZE], exchange)

    assert secret.hex() == vector["ss"]


@pytest.mark.parametrize("vector", XWING_VECTORS)
def test_the_combiner_matches_the_draft(vector: dict[str, str]) -> None:
    """Each input from the vector's own values: the X25519 part from the encapsulation seed's
    second half, ML-KEM's secret by decapsulation."""
    key = kems.xwing_private_key(bytes.fromhex(vector["seed"]))
    ciphertext = bytes.fromhex(vector["ct"])
    ephemeral = X25519PrivateKey.from_private_bytes(bytes.fromhex(vector["eseed"])[32:])
    pk_x = X25519PublicKey.from_public_bytes(bytes.fromhex(vector["pk_x"]))
    ct_x = ephemeral.public_key().public_bytes_raw()
    exchange = Exchange(b"", ct_x, pk_x.public_bytes_raw(), ephemeral.exchange(pk_x))
    mlkem_secret = key.mlkem.decapsulate(ciphertext[:MLKEM_CIPHERTEXT_SIZE])
    material = mlkem_secret + exchange.secret + ct_x + exchange.recipient + LABEL

    assert ct_x == ciphertext[MLKEM_CIPHERTEXT_SIZE:]
    assert kems.xwing_secret(mlkem_secret, exchange).hex() == vector["ss"]
    assert hashlib.sha3_256(material).hexdigest() == vector["ss"]


def test_encapsulation_and_decapsulation_agree() -> None:
    """The X25519 part goes through Elligator 2: ``ct_X`` is the dirty ephemeral key, on both
    sides, and the X25519 secret is the clean key's."""
    key = kems.xwing_private_key(bytes(range(32)))
    public = kems.XWingPublicKey.from_bytes(key.public_key().public_bytes())
    shared = set()

    for _ in range(10):
        sent = kems.exchange_with(public.x25519)
        ciphertext, secret = kems.xwing_encapsulate(public, sent)
        received = kems.exchange_from(sent.stored, key.x25519)

        assert received == sent
        assert len(ciphertext) == MLKEM_CIPHERTEXT_SIZE
        assert kems.xwing_decapsulate(key, ciphertext, received) == secret
        shared.add(secret)

    assert len(shared) == 10


def test_another_key_gets_another_secret() -> None:
    key, other = kems.xwing_private_key(bytes(32)), kems.xwing_private_key(bytes([1]) * 32)
    public = key.public_key()
    sent = kems.exchange_with(public.x25519)
    ciphertext, secret = kems.xwing_encapsulate(public, sent)
    received = kems.exchange_from(sent.stored, other.x25519)

    assert received is not None
    assert kems.xwing_decapsulate(other, ciphertext, received) != secret


def test_any_ciphertext_decapsulates() -> None:
    """ML-KEM's implicit rejection: a ciphertext nobody made gives a secret nobody shares."""
    key = kems.xwing_private_key(bytes(32))
    exchange = kems.exchange_with(key.public_key().x25519)
    secrets = {
        kems.xwing_decapsulate(key, ciphertext, exchange)
        for ciphertext in (bytes(1088), bytes([0xFF]) * 1088, bytes(range(256)) * 4 + bytes(64))
    }

    assert len(secrets) == 3


def test_the_private_parts_stay_out_of_the_repr() -> None:
    key = kems.xwing_private_key(bytes(32))

    assert "mlkem" not in repr(key)
    assert "x25519" not in repr(key)


def _public_key(*, mlkem: bytes | None = None, x25519: bytes | None = None) -> bytes:
    public = kems.xwing_private_key(bytes(32)).public_key().public_bytes()
    mlkem = public[: kems.MLKEM_PUBLIC_KEY_SIZE] if mlkem is None else mlkem
    x25519 = public[kems.MLKEM_PUBLIC_KEY_SIZE :] if x25519 is None else x25519

    return mlkem + x25519


def _over_the_modulus() -> bytes:
    """An ML-KEM public key whose first 12-bit coefficient is 4095, which FIPS 203's
    encapsulation key check refuses."""
    mlkem = bytearray(_public_key()[: kems.MLKEM_PUBLIC_KEY_SIZE])
    mlkem[0] = 0xFF
    mlkem[1] |= 0x0F

    return bytes(mlkem)


@pytest.mark.parametrize(
    "data",
    [
        _public_key()[:-1],
        _public_key() + bytes(1),
        _public_key(mlkem=_over_the_modulus()),
        _public_key(x25519=bytes(32)),
        _public_key(x25519=bytes([0xFF]) * 32),
        *(_public_key(x25519=u.to_bytes(32, "little")) for u in sorted(curve25519._SMALL_ORDER)),
    ],
)
def test_public_keys_nobody_can_have_are_refused(data: bytes) -> None:
    with pytest.raises(ValueError, match=r"X-Wing|X25519|ML-KEM"):
        kems.XWingPublicKey.from_bytes(data)


def test_a_seed_has_a_fixed_size() -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        kems.xwing_private_key(bytes(31))


def test_without_ml_kem_post_quantum_keys_are_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    """A cryptography built against an OpenSSL older than 3.5 has no ML-KEM."""
    public = _public_key()
    monkeypatch.setattr(backend, "mlkem_supported", lambda: False)

    with pytest.raises(NotAvailableError, match=f"^{kems.MLKEM_UNAVAILABLE}$"):
        kems.xwing_private_key(bytes(32))

    with pytest.raises(NotAvailableError, match=f"^{kems.MLKEM_UNAVAILABLE}$"):
        kems.XWingPublicKey.from_bytes(public)
