"""A trellis channel's 32-byte lead (docs/format.md#trellis-channels): a 256-bit code over the
same units as the 16-byte lead, the stream after it laid out as for a 16-byte prefix. A
recipient frame's prefix goes there."""

import numpy as np
import pytest

from cipherstitch import container
from cipherstitch.container import SEQUENTIAL_SEED
from cipherstitch.errors import CapacityError
from cipherstitch.methods import trellis
from cipherstitch.methods.feistel import UNKEYED_SEED

from .test_slots import (
    BINARY,
    CODINGS,
    PREFIX,
    SEED,
    Values,
    _cover,
    _random_bytes,
    _reference_read,
    _Values,
)

WIDE_PREFIX = bytes(range(32))
SEEDS = pytest.mark.parametrize(
    "seed", [None, SEED, SEQUENTIAL_SEED], ids=["public", "keyed", "sequential"]
)


@CODINGS
@SEEDS
@pytest.mark.parametrize("size", [0, 1, 64, 65, 300])
def test_a_32_byte_prefix_reads_back_from_its_lead(
    size: int, seed: bytes | None, config: trellis.Config
) -> None:
    body = _random_bytes(size)
    embedded = _Values(_Values(_cover(48_000), config).write(WIDE_PREFIX, body, seed), config)

    assert embedded.read_prefix(32) == container.read_prefix(embedded, 32) == WIDE_PREFIX
    assert embedded.read(32, size, seed) == body
    assert embedded.read(32, min(size, 10), seed) == body[:10]


@CODINGS
@SEEDS
def test_the_wide_lead_matches_the_reference_implementation(
    seed: bytes | None, config: trellis.Config
) -> None:
    """The lead is a code of 256 bits where the 16-byte lead's is of 128, and a public body
    starts at stream position 0, as after a 16-byte prefix."""
    body = _random_bytes(300)
    embedded = _Values(_cover(30_000), config).write(WIDE_PREFIX, body, seed)
    order = UNKEYED_SEED if seed is None else seed
    is_ternary = config.format.is_ternary

    assert _reference_read(embedded, order, is_ternary=is_ternary, lead_size=32) == (
        WIDE_PREFIX,
        body,
    )
    assert _Values(embedded, config).read(0, 16, None) != WIDE_PREFIX[:16]


@pytest.mark.parametrize("seed", [None, SEED], ids=["public", "keyed"])
def test_a_shorter_prefix_than_32_bytes_pads_the_wide_lead(seed: bytes | None) -> None:
    """As a 16-byte lead takes a shorter prefix. A public body starts in the lead."""
    prefix, body = WIDE_PREFIX[:20], _random_bytes(100)
    channel = _Values(_cover(30_000))
    embedded = _Values(channel.write(prefix, body, seed))

    assert channel.capacity(20) == channel.capacity(32) + 12
    assert embedded.read_prefix(20) == prefix
    assert embedded.read(20, len(body), seed) == body


def test_the_wide_lead_takes_no_room_from_the_stream() -> None:
    """Its 16 more bytes fill the lead's units, which hold 16 bytes for any shorter prefix."""
    channel = _Values(_cover(48_000))
    stream = channel.capacity(16)

    assert (channel.capacity(32), channel.capacity(0)) == (stream, stream + 16)
    assert channel.stored_limit(32) == channel.stored_limit(16) == channel.stored_limit(0) - 16
    assert [trellis.lead_bytes(size) for size in (0, 16, 17, 32)] == [16, 16, 32, 32]


def test_no_lead_holds_a_prefix_longer_than_32_bytes() -> None:
    channel = _Values(_cover(48_000))
    embedded = _Values(channel.write(WIDE_PREFIX, b"body", SEED))

    assert channel.capacity(33) == channel.stored_limit(33) == 0
    assert embedded.read(33, 4, SEED) == embedded.read(33, 4, None) == b""
    assert embedded.read_prefix(33) == b""

    with pytest.raises(CapacityError):
        channel.write(bytes(33), b"", SEED)


def test_a_16_byte_prefix_still_reads_from_the_16_byte_lead() -> None:
    """read_prefix and read(0, …) agree up to 16 bytes, and neither lead reads as the
    other."""
    embedded = _Values(_Values(_cover(48_000)).write(PREFIX, b"body", SEED))

    assert embedded.read_prefix(16) == embedded.read(0, 16, None) == PREFIX
    assert embedded.read_prefix(32)[:16] != PREFIX


def test_the_payload_rate_counts_the_wide_lead() -> None:
    """A million units: lead 16 384, head 65 536."""
    channel = _Values(np.zeros(1_000_000, dtype=np.int64))

    assert channel._rate(WIDE_PREFIX, _random_bytes(10)) == pytest.approx(
        (256 + 560) / (16_384 + 65_536), rel=1e-12
    )


def _scarce_lead(count: int) -> Values:
    """Noise, but its lead units all white, a value that can't flip its second bit, but for
    one unit in 62: enough for a 128-bit lead's 64 second bits, never for a 256-bit lead's
    128."""
    values = _cover(count)
    regions = trellis.Regions.of(count)
    lead = regions.lead_indices()
    values[lead] = 255
    values[lead[:: regions.lead // 96]] = 100

    return values


def test_a_lead_too_scarce_for_256_bits_leaves_no_room_for_32_bytes() -> None:
    """The capacity is 0 for a 32-byte prefix, so every write with one is refused, while a
    16-byte prefix still fits. Binary coding steps a white value's parity down, so there
    every value takes a bit."""
    values = _scarce_lead(48_000)
    channel = _Values(values)
    body = _random_bytes(200)

    assert channel.capacity(16) > 200
    assert channel.capacity(32) == 0
    assert _Values(channel.write(PREFIX, body, SEED)).read(16, 200, SEED) == body

    with pytest.raises(CapacityError, match="holds at most 0"):
        channel.write(WIDE_PREFIX, b"", SEED)

    assert _Values(values, BINARY).capacity(32) == _Values(values, BINARY).capacity(16) > 0


# The two lowest bits of 2560 values, high bit first, holding WIDE_PREFIX and VECTOR_BODY: in
# the keyed order of VECTOR_SEED and in the public order. They pin the 256-bit lead's code and
# the public stream after it (docs/format.md#trellis-channels). Never regenerate them: hidden
# data depends on them.
VECTOR_BODY = b"cipherstitch" * 8
VECTOR_SEED = bytes(range(64, 96))
WIDE_VECTORS = {
    "keyed": (
        "9e94eb2916666a85f708a0dba20c99b2e0aa80141740bebd9a14ad7ef5f4bab50ac0439d793de24d"
        "ae9374af237f575430bc55cc998ee5b34aad7584ade27ce25d06635be9dd53513de41858f92e5bf3"
        "27210c65174c084e654873ab286fbad88b85fc8770ec59b92f8b7b872505027796ab557bf8799917"
        "ec3074823dd20c69c3ada1eee2e7bbfbc2407130971932a5182c54e06ed277a4f77102bbb4ac5795"
        "ed460ad3b969b59fb8bbdfeed5edcf1a7ba64180ab7f69fea4c7e8713f7d44d8d8c2a8ae5ccb76f9"
        "faa47f9203bc1583027b5c3055ce307f7dbbe92128586681d58a63689b88f1912e06fde41c99e05d"
        "d3ea10006e811846605f86826e88a5661b74b77f7c5a40336f4ddb7957b78ea7ed424d22f49f0656"
        "504c1b1ec58dd188380b20e5064de231b727c7df12d5d28adaad0d307d6c163426dbdc69e48513de"
        "f9e884530a796daa36dd5e2541f42c83ba2425a346878cc1b9974c5396a558e4a72907f0389717f1"
        "70c0549c3dd9ce2890778c8fec2d56e79dbce4d810079a745b5b371458f8fe0c2caa1b9f848c532f"
        "15b69ce5158bdc93b20d48cf7dbf05b85c89c3bde1dcc1e03142da6157c8a6ded99e55eae25bc95c"
        "fa7b77081de65b58cd1bb979e1de826fb600eec2f3fece1e8217cc8a6ea8db845b0f33dbb050bd9b"
        "e34f7f8911cf4913be804f23474dccbfdf0813dfc644228ac5bf93ce6ffb8dadfe0c834be0bd3e75"
        "d8a6a342f56d36b95ce7ddb044d891dfc437ea5b31618929725178f29576f61da1a0588584461fdb"
        "98fce1784f37c67f8e2e77cd6d4912cfdc1ab8fb705bc67d6f6c70180cea95acadb2f255ba9b34f8"
        "e07b1ecbeb828b21099249b8430921f2e9e149dcbe0c0532dac41d596e5ac233a3a100d38dc9a929"
    ),
    "public": (
        "9f942829256a6995f708acdba2009ab224aa80151744bead9a14ad7ef5f4fab50ec3439d493ce58d"
        "ad8384af237f575420bc55cdd98ee5bf46ad75b7aee27fd25d06635be5de53503de4d848391e5b37"
        "27610065174c084e64487fab386bbac89685fc86302c59b8128b7b87250430778aea453bf879a917"
        "ec3074b23dd20069cfaca0e2e2e7cbfac3407230971d33a618dc54e06ed237b4f771028bb4ac5756"
        "ed463ad3b929b59fb8bbdf2fc5edc3db7ba791806b7f69fea4c7e975737d44d8d8c2acae88cb76f9"
        "baa43f9203bc1883c37b5d30150e304f7dbbedf1389866c5d68a73699788f1122e02fde40c99a09d"
        "d3eb130c6f811846605386826e88a5661774777f707a40336f8ddb7a57b78ea4ee424de1f49f0656"
        "504c1b4ec59cd1c8740820e5fa4de231b72487df1695928bda9d0d317eac223536dbdc69e48513de"
        "e8e887530a79deaa37ed5a2551b02c83bee429a3468781c1b9964c53969518e0a7e907f0388717f1"
        "07c0589839d98f2890474c8fec6d57d69dbce4d810c79a345b98272418f83e0c2caa1fdf84cc922e"
        "15b79ce5158bdf93f20d48cf79bf05b850b9c3fee1fcc1e03142da6697c8a5ded99d59eae27bc99c"
        "faaf76081de60b589d0bb849c5ee826f8600eec2f7face1ab2148c8a2ea4db845b0333eab054b99b"
        "e38f7f8911cf4910be800c23478dd0bfdf4817dbca406286c58793ce6efbcea1fe0c834be0bd1a75"
        "18a6e372e56d76a95cf79db144d891dfc703ea9b32619929321279f3e976f61df1a0588588461fcb"
        "58ffe1758f37c63e8e2e77cd6d4a120fd05ab8ea705bca7d7f6cb0d80cf695a8bc82f254ba9834f8"
        "e0742ecbeb828b2005914938430121f2e9e509dc7e4c0572ea841d596e5ac233a3a101c38cc6a92e"
    ),
}
# The same with Research's binary coding, in the keyed order: the parities of 2560 values,
# high bit first. Never regenerate it either.
WIDE_BINARY_VECTOR = (
    "0ff76f80c0543e8b34b5f3475c7bbb5b78b015d816ed53524a4ec8648c7bde3b591e1af40d932338"
    "c5710890ad8ba526e15b5b9a43a41e67f13645016aa4f182b46f6a5570f776e983b0fb58687baf58"
    "18cc3053d3278188611925a4df5aefc62f6239fea83554e53924b6ba63ac182ae0a67f4990023ee7"
    "a4d555076c37bd30487e5a91c28ebb053faa9a91773463e36e75b9695e3aaab1db618f1cd0c7bcfb"
    "84395c5de16caaecfa32df550ce7733a517217168fbecfe7fd23f6584f69f6458485613ba07e96a4"
    "ec4d6b6805406cd3391212ce0bad6421bfc3a86149d581aa4c830c3bd502d601aaec3c6e7d7c2f4f"
    "de79f04b1582db3a08c81f026e68ea6ae4a7d637acdaddc0210e4a039260f4e41213a0988e38af31"
    "beb479278d8455ac5aa2c1e05fd9999949b16eda7d947a226ff4c55a52afb5636b2a5145cfbf16e7"
)


@pytest.mark.parametrize(("name", "seed"), [("keyed", VECTOR_SEED), ("public", None)])
def test_the_wide_lead_vectors_stay_readable(name: str, seed: bytes | None) -> None:
    raw = np.unpackbits(np.frombuffer(bytes.fromhex(WIDE_VECTORS[name]), dtype=np.uint8))
    channel = _Values(2 * raw[0::2].astype(np.int64) + raw[1::2])

    assert channel.read_prefix(32) == WIDE_PREFIX
    assert channel.read(32, len(VECTOR_BODY), seed) == VECTOR_BODY


def test_the_wide_binary_vector_stays_readable() -> None:
    raw = np.frombuffer(bytes.fromhex(WIDE_BINARY_VECTOR), dtype=np.uint8)
    parities = np.unpackbits(raw).astype(np.int64)
    channel = _Values(parities, BINARY)

    assert channel.read_prefix(32) == WIDE_PREFIX
    assert channel.read(32, len(VECTOR_BODY), VECTOR_SEED) == VECTOR_BODY
    assert _Values(parities).read_prefix(32) != WIDE_PREFIX
