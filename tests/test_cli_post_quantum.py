"""The command line's post-quantum keys, Research mode only: ``keygen --pq``, ``hide --pq`` and
``--classical``, the key exchange and its note on stderr, the size warning, the third line of
``capacity --research``, and ``pubkey`` and ``reveal -k`` with a PQ-ready key."""

from pathlib import Path

import pytest
from cryptography.hazmat.backends.openssl.backend import backend

from cipherstitch import cli, extension_loader, key_exchanges, service, standard
from cipherstitch.recipients.keys import Kind, PrivateKey, PublicKey
from cipherstitch.service import KeyExchange

from .conftest import ImageFactory
from .test_cli_keys import ADVICE, VERY_STRONG, _prompts

PQ_READY = PrivateKey(Kind.POST_QUANTUM, bytes(range(32)))
CLASSICAL_KEY = PrivateKey(Kind.CLASSICAL, bytes(range(32)))
LARGE = (320, 240)  # 20 144 bytes in Research mode, past the size warning
SIZE_WARNING = (
    "warning: The post-quantum part takes 1.2 KiB, over a quarter of what this file holds. "
    "Classical key exchange takes 16 B."
)
PQ_READY_LINE = (
    "This public key is PQ-ready, about 2000 characters long. Anyone can send to it with "
    "classical key exchange, and senders in Research mode can also use its post-quantum part"
)


@pytest.fixture(scope="module")
def pq_ready() -> PublicKey:
    return PQ_READY.public_key()


@pytest.fixture
def note(tmp_path: Path) -> Path:
    path = tmp_path / "note.txt"
    path.write_bytes(b"meet at noon")

    return path


@pytest.fixture
def no_mlkem(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(backend, "mlkem_supported", lambda: False)


def _fingerprint_line(key: PublicKey) -> str:
    return (
        f"Hiding for the public key with the fingerprint {key.fingerprint}. Check it with the "
        "recipient, in person or by phone"
    )


def _hide(cover: Path, note: Path, output: Path, key: PublicKey, *options: str) -> int:
    return cli.main(["hide", str(cover), str(note), "-o", str(output), "-r", key.text, *options])


def test_keygen_makes_a_pq_ready_key_in_research_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "me.cskey"
    _prompts(monkeypatch, VERY_STRONG, VERY_STRONG)

    assert cli.main(["keygen", str(path), "--pq", "--research"]) == 0

    key = service.unlock_private_key(path, VERY_STRONG).public_key()
    out, err = capsys.readouterr()

    assert key.kind is Kind.POST_QUANTUM
    assert out == f"{key.text}\n"
    assert key.text.startswith("ciphstpq1")
    assert len(key.text) == 2022
    assert err.splitlines()[:3] == [
        f"Saved the private key to {path}",
        PQ_READY_LINE,
        f"Fingerprint: {key.fingerprint}",
    ]
    assert ADVICE in err


@pytest.mark.parametrize(
    ("options", "error"),
    [
        ([], f"{standard.POST_QUANTUM_OFF} (--research)"),
        (["--research"], key_exchanges.POST_QUANTUM_UNAVAILABLE),
    ],
    ids=["standard", "no-mlkem"],
)
def test_keygen_refuses_pq_before_the_passphrase(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    options: list[str],
    error: str,
) -> None:
    """Standard mode leaves post-quantum keys to Research mode, and a cryptography library
    without ML-KEM can't make them."""
    path = tmp_path / "me.cskey"
    _prompts(monkeypatch)

    if options:
        monkeypatch.setattr(backend, "mlkem_supported", lambda: False)

    assert cli.main(["keygen", str(path), "--pq", *options]) == 1
    assert capsys.readouterr() == ("", f"error: {error}\n")
    assert not path.exists()


def test_pubkey_prints_a_pq_ready_key_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "me.cskey"
    service.new_private_key(path, VERY_STRONG, is_research=True, kind=service.KeyKind.POST_QUANTUM)
    key = service.unlock_private_key(path, VERY_STRONG).public_key()
    _prompts(monkeypatch, VERY_STRONG)

    assert cli.main(["pubkey", str(path)]) == 0
    assert capsys.readouterr() == (
        f"{key.text}\n",
        f"Fingerprint: {key.fingerprint}\n{ADVICE}\n",
    )


def test_standard_mode_hides_for_the_classical_part_and_says_so(
    make_image: ImageFactory,
    note: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """D5: with the note. ``reveal -k`` opens it with the PQ-ready private key file."""
    output, key_path = tmp_path / "out.png", tmp_path / "me.cskey"
    kind = service.KeyKind.POST_QUANTUM
    private = service.new_private_key(key_path, VERY_STRONG, is_research=True, kind=kind)
    key = private.public_key()
    _prompts(monkeypatch)

    assert _hide(make_image(), note, output, key) == 0
    assert capsys.readouterr() == (
        f"Hidden note.txt in {output}\n",
        f"{_fingerprint_line(key)}\nKey exchange: classical. {key_exchanges.STANDARD_NOTE}\n",
    )
    assert service.reveal(output, tmp_path / "check", private_key=private).key_exchange is (
        KeyExchange.CLASSICAL
    )

    asked = _prompts(monkeypatch, VERY_STRONG)

    assert cli.main(["reveal", str(output), "-d", str(tmp_path / "out"), "-k", str(key_path)]) == 0
    assert asked == ["Passphrase for me.cskey: "]
    assert (tmp_path / "out" / "note.txt").read_bytes() == b"meet at noon"


@pytest.mark.parametrize(("size", "is_warned"), [((96, 72), True), (LARGE, False)])
def test_research_mode_hides_post_quantum_for_a_pq_ready_key(
    make_image: ImageFactory,
    note: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    pq_ready: PublicKey,
    size: tuple[int, int],
    is_warned: bool,
) -> None:
    """D6, with the note and, on a small carrier, D4's warning, which never stops it."""
    output = tmp_path / "out.png"
    _prompts(monkeypatch)

    assert _hide(make_image(size=size), note, output, pq_ready, "--research") == 0

    out, err = capsys.readouterr()
    *warnings, fingerprint, exchange = err.splitlines()

    assert out == f"Hidden note.txt in {output}\n"
    assert (SIZE_WARNING in warnings) is is_warned
    assert fingerprint == _fingerprint_line(pq_ready)
    assert exchange == f"Key exchange: hybrid post-quantum. {key_exchanges.HYBRID_NOTE}"
    assert service.reveal(output, tmp_path / "out", private_key=PQ_READY).key_exchange is (
        KeyExchange.POST_QUANTUM
    )


@pytest.mark.parametrize(
    ("kind", "options", "line"),
    [
        (Kind.POST_QUANTUM, ["--classical"], f"classical. {key_exchanges.CLASSICAL_PART_NOTE}"),
        (Kind.POST_QUANTUM, ["--pq"], f"hybrid post-quantum. {key_exchanges.HYBRID_NOTE}"),
        (Kind.CLASSICAL, [], f"classical. {key_exchanges.CLASSICAL_KEY_NOTE}"),
        (Kind.CLASSICAL, ["--classical"], f"classical. {key_exchanges.CLASSICAL_KEY_NOTE}"),
    ],
    ids=["pq-ready-classical", "pq-ready-pq", "classical", "classical-classical"],
)
def test_research_mode_says_which_key_exchange_it_used(
    make_image: ImageFactory,
    note: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    pq_ready: PublicKey,
    kind: Kind,
    options: list[str],
    line: str,
) -> None:
    key = pq_ready if kind is Kind.POST_QUANTUM else CLASSICAL_KEY.public_key()
    private = PQ_READY if kind is Kind.POST_QUANTUM else CLASSICAL_KEY
    output = tmp_path / "out.png"
    _prompts(monkeypatch)

    assert _hide(make_image(size=LARGE), note, output, key, "--research", *options) == 0
    assert capsys.readouterr().err.splitlines() == [_fingerprint_line(key), f"Key exchange: {line}"]

    revealed = service.reveal(output, tmp_path / "out", private_key=private).key_exchange
    used = KeyExchange.POST_QUANTUM if "--pq" in options else KeyExchange.CLASSICAL

    assert revealed is used


def test_standard_mode_accepts_classical_and_prints_as_before(
    make_image: ImageFactory,
    note: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A classical key in Standard mode has no key exchange to choose: no note."""
    key, output = CLASSICAL_KEY.public_key(), tmp_path / "out.png"
    _prompts(monkeypatch)

    assert _hide(make_image(), note, output, key, "--classical") == 0
    assert capsys.readouterr().err == f"{_fingerprint_line(key)}\n"


@pytest.mark.parametrize(
    ("kind", "options", "errors"),
    [
        (
            Kind.POST_QUANTUM,
            ["--pq"],
            [
                f"error: {standard.POST_QUANTUM_OFF}",
                "hint: Research mode allows this. Add --research",
            ],
        ),
        (Kind.CLASSICAL, ["--pq", "--research"], [f"error: {key_exchanges.CLASSICAL_KEY}"]),
    ],
    ids=["standard", "classical-key"],
)
def test_pq_is_refused_in_standard_mode_and_for_a_classical_key(
    make_image: ImageFactory,
    note: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    pq_ready: PublicKey,
    kind: Kind,
    options: list[str],
    errors: list[str],
) -> None:
    key = pq_ready if kind is Kind.POST_QUANTUM else CLASSICAL_KEY.public_key()
    output = tmp_path / "out.png"
    _prompts(monkeypatch)

    assert _hide(make_image(), note, output, key, *options) == 1
    assert capsys.readouterr().err.splitlines() == errors
    assert not output.exists()


@pytest.mark.parametrize("flag", ["--pq", "--classical"])
def test_a_key_exchange_flag_needs_a_recipient(
    make_image: ImageFactory,
    note: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    flag: str,
) -> None:
    _prompts(monkeypatch)
    args = ["hide", str(make_image()), str(note), "-o", str(tmp_path / "out.png"), "-e"]

    assert cli.main([*args, "--research", flag]) == 1
    assert capsys.readouterr().err == f"error: {flag} needs --recipient\n"


def test_pq_and_classical_dont_go_together(
    make_image: ImageFactory, note: Path, tmp_path: Path, pq_ready: PublicKey
) -> None:
    with pytest.raises(SystemExit) as exit_info:
        _hide(make_image(), note, tmp_path / "out.png", pq_ready, "--pq", "--classical")

    assert exit_info.value.code == 2


@pytest.mark.usefixtures("no_mlkem")
def test_without_mlkem_research_mode_asks_for_classical(
    make_image: ImageFactory,
    note: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    pq_ready: PublicKey,
) -> None:
    """The PQ-ready key's default is refused with the reason, and --classical hides."""
    cover, output = make_image(size=LARGE), tmp_path / "out.png"
    _prompts(monkeypatch)

    assert _hide(cover, note, output, pq_ready, "--research") == 1
    assert capsys.readouterr().err == f"error: {key_exchanges.POST_QUANTUM_UNAVAILABLE}\n"
    assert _hide(cover, note, output, pq_ready, "--research", "--classical") == 0
    assert service.reveal(output, tmp_path / "out", private_key=PQ_READY).key_exchange is (
        KeyExchange.CLASSICAL
    )


def test_capacity_adds_the_post_quantum_room_with_research(
    make_image: ImageFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    """The third line, only with --research: the output without it is as before."""
    cover = make_image(size=LARGE)

    assert cli.main(["capacity", str(cover)]) == 0

    lines = capsys.readouterr().out.splitlines()

    assert cli.main(["capacity", str(cover), "--research"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        *lines,
        "For hybrid post-quantum key exchange: 18876 bytes in Research mode",
    ]
    assert lines[0].endswith(", 20144 bytes in Research mode")
    assert 20144 - key_exchanges.extra_size(KeyExchange.POST_QUANTUM) == 18876


@pytest.mark.usefixtures("no_mlkem")
def test_capacity_says_why_post_quantum_cant_run(
    make_image: ImageFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["capacity", str(make_image()), "--research"]) == 0
    assert capsys.readouterr().out.splitlines()[-1] == (
        f"For hybrid post-quantum key exchange: {key_exchanges.POST_QUANTUM_UNAVAILABLE}"
    )


def test_standard_mode_never_loads_the_extensions_for_a_pq_ready_key(
    make_image: ImageFactory,
    note: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    pq_ready: PublicKey,
) -> None:
    def load() -> extension_loader.Loaded:
        raise AssertionError("Standard mode loaded the extensions")

    monkeypatch.setattr(extension_loader, "load", load)
    cover = make_image()
    _prompts(monkeypatch)

    assert _hide(cover, note, tmp_path / "out.png", pq_ready) == 0
    assert _hide(cover, note, tmp_path / "out-2.png", pq_ready, "--classical") == 0
    assert _hide(cover, note, tmp_path / "out-3.png", pq_ready, "--pq") == 1

    capsys.readouterr()

    assert cli.main(["capacity", str(cover)]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 2


@pytest.mark.parametrize(
    ("command", "phrases"),
    [
        ("keygen", ["--pq", "PQ-ready key", "about 2000 characters"]),
        ("hide", ["--pq", "--classical", "hybrid post-quantum key exchange", "PQ-ready key"]),
        ("capacity", ["hybrid post-quantum key exchange"]),
    ],
)
def test_the_help_explains_the_post_quantum_options(
    capsys: pytest.CaptureFixture[str], command: str, phrases: list[str]
) -> None:
    with pytest.raises(SystemExit):
        cli.main([command, "--help"])

    help_text = " ".join(capsys.readouterr().out.split())

    assert all(phrase in help_text for phrase in phrases)
